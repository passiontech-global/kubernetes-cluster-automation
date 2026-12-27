// s3v4.go — minimal AWS SigV4 + S3/R2 HTTP client for backup upload,
// download, paginated ListObjectsV2, multipart upload (>50 MiB), and
// retention deletion. Lives in internal/platform so domain packages
// (kinebackup, drverify) share one tested implementation.
package s3v4

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/passiontech-global/kubernetes-cluster-automation/libs/hostkit/httpx"
)

const (
	// EmptySHA256 is the hex SHA-256 digest of an empty payload.
	EmptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	defaultRegion       = "auto"
	multipartThreshold  = 50 * 1024 * 1024
	multipartPartSize   = 16 * 1024 * 1024
	defaultMaxListPages = 1000
	maxErrorBodyBytes   = 300
	maxResponseXMLBytes = 16 << 20
	maxS3Attempts       = 3
	s3RetryBaseDelay    = 100 * time.Millisecond
	s3RetryMaxDelay     = 10 * time.Second
	abortTimeout        = 15 * time.Second
)

// HTTPError is returned when R2/S3 responds with an unexpected HTTP status.
type HTTPError struct {
	StatusCode int
	Op         string
	Body       string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("R2 %s HTTP %d: %s", e.Op, e.StatusCode, e.Body)
}

// ObjectMeta describes one non-empty object returned by ListObjectsV2.
type ObjectMeta struct {
	Key              string
	Size             int64
	LastModifiedRaw  string
	LastModifiedUnix int64
}

// Client talks to an S3-compatible endpoint (Cloudflare R2) using SigV4.
type Client struct {
	Endpoint   string
	Bucket     string
	AccessKey  string
	SecretKey  string
	Region     string
	HTTPClient *http.Client
	Now        func() time.Time

	// MultipartThreshold / MultipartPartSize override the 50 MiB / 16 MiB
	// defaults in tests so multipart upload + abort paths run without
	// allocating 50 MiB fixtures.
	MultipartThreshold int64
	MultipartPartSize  int64

	defaultClientOnce sync.Once
	defaultClient     atomic.Pointer[http.Client]
}

func (c *Client) region() string {
	if c.Region != "" {
		return c.Region
	}
	return defaultRegion
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now().UTC()
	}
	return time.Now().UTC()
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	c.defaultClientOnce.Do(func() {
		tr := httpx.PooledTransport(4, nil)
		tr.DialContext = (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		tr.TLSHandshakeTimeout = 15 * time.Second
		tr.ResponseHeaderTimeout = 60 * time.Second
		tr.ExpectContinueTimeout = 2 * time.Second
		c.defaultClient.Store(&http.Client{
			// Per-phase transport timeouts govern slow/stalled connections
			// without cutting off legitimate large backup transfers mid-stream.
			// Never auto-follow redirects on SigV4-signed requests: the
			// Authorization header is bound to the original Host/URI and
			// following redirects can leak or break PUT/POST bodies.
			Timeout:   0,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		})
	})
	return c.defaultClient.Load()
}

// CloseIdleConnections closes idle keep-alive connections on the client's
// HTTP transport. Safe to call on nil receivers or before any request runs.
func (c *Client) CloseIdleConnections() {
	if c == nil {
		return
	}
	if c.HTTPClient != nil {
		c.HTTPClient.CloseIdleConnections()
		return
	}
	if hc := c.defaultClient.Load(); hc != nil {
		hc.CloseIdleConnections()
	}
}

func (c *Client) multipartThreshold() int64 {
	if c.MultipartThreshold > 0 {
		return c.MultipartThreshold
	}
	return multipartThreshold
}

func (c *Client) multipartPartSize() int64 {
	if c.MultipartPartSize > 0 {
		return c.MultipartPartSize
	}
	return multipartPartSize
}

// NormalizeEndpoint ensures the endpoint carries a scheme and parses it.
func NormalizeEndpoint(endpoint string) (*url.URL, error) {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep == "" {
		return nil, errors.New("empty S3 endpoint")
	}
	if !strings.HasPrefix(ep, "http://") && !strings.HasPrefix(ep, "https://") {
		ep = "https://" + ep
	}
	u, err := url.Parse(ep)
	if err != nil {
		return nil, fmt.Errorf("parse endpoint %q: %w", endpoint, err)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("endpoint %q missing host", endpoint)
	}
	return u, nil
}

// EncodeURI encodes a path segment per AWS SigV4 rules (unreserved: A-Z a-z 0-9 - _ . ~).
// When keepSlash is true, '/' characters are preserved unescaped.
func EncodeURI(s string, keepSlash bool) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
			ch == '-' || ch == '_' || ch == '.' || ch == '~' {
			b.WriteByte(ch)
			continue
		}
		if keepSlash && ch == '/' {
			b.WriteByte('/')
			continue
		}
		fmt.Fprintf(&b, "%%%02X", ch)
	}
	return b.String()
}

// EncodeQueryParams encodes query parameter keys/values per SigV4 and sorts
// the encoded pairs by key (then value).
func EncodeQueryParams(params [][2]string) string {
	if len(params) == 0 {
		return ""
	}
	encoded := make([][2]string, len(params))
	for i, kv := range params {
		encoded[i] = [2]string{EncodeURI(kv[0], false), EncodeURI(kv[1], false)}
	}
	sort.Slice(encoded, func(i, j int) bool {
		if encoded[i][0] == encoded[j][0] {
			return encoded[i][1] < encoded[j][1]
		}
		return encoded[i][0] < encoded[j][0]
	})
	parts := make([]string, len(encoded))
	for i, kv := range encoded {
		parts[i] = kv[0] + "=" + kv[1]
	}
	return strings.Join(parts, "&")
}

// SignHeaders computes AWS Signature Version 4 headers for an S3 request.
func SignHeaders(
	method, host, canonicalURI, canonicalQS, accessKey, secretKey, payloadHash, region string,
	extra map[string]string,
	now time.Time,
) http.Header {
	if region == "" {
		region = defaultRegion
	}
	if payloadHash == "" {
		payloadHash = EmptySHA256
	}
	ts := now.UTC()
	amzDate := ts.Format("20060102T150405Z")
	dateStamp := ts.Format("20060102")

	lowerMap := map[string]string{
		"host":                 host,
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	for k, v := range extra {
		lowerMap[strings.ToLower(k)] = strings.TrimSpace(v)
	}
	keys := make([]string, 0, len(lowerMap))
	for k := range lowerMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonHdrs strings.Builder
	for _, k := range keys {
		canonHdrs.WriteString(k)
		canonHdrs.WriteByte(':')
		canonHdrs.WriteString(lowerMap[k])
		canonHdrs.WriteByte('\n')
	}
	signedHdrs := strings.Join(keys, ";")

	canonicalReq := method + "\n" + canonicalURI + "\n" + canonicalQS + "\n" +
		canonHdrs.String() + "\n" + signedHdrs + "\n" + payloadHash
	canonHash := sha256Hex([]byte(canonicalReq))

	scope := dateStamp + "/" + region + "/s3/aws4_request"
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + canonHash

	kDate := hmacSHA256([]byte("AWS4"+secretKey), []byte(dateStamp))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte("s3"))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	sig := hex.EncodeToString(hmacSHA256(kSigning, []byte(stringToSign)))

	hdr := make(http.Header)
	hdr.Set("Host", host)
	hdr.Set("x-amz-content-sha256", payloadHash)
	hdr.Set("x-amz-date", amzDate)
	hdr.Set("Authorization", fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		accessKey, scope, signedHdrs, sig,
	))
	for k, v := range extra {
		hdr.Set(k, v)
	}
	return hdr
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	_, _ = m.Write(data)
	return m.Sum(nil)
}

func sha256Hex(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

func fileSliceSHA256(f *os.File, offset, length int64) (string, error) {
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", err
	}
	h := sha256.New()
	if _, err := io.CopyN(h, f, length); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (c *Client) doBytes(
	ctx context.Context,
	op, method, canonicalURI, canonicalQS string,
	body []byte,
	contentType string,
) (int, http.Header, []byte, error) {
	parsed, err := NormalizeEndpoint(c.Endpoint)
	if err != nil {
		return 0, nil, nil, err
	}
	payloadHash := sha256Hex(body)
	var extra map[string]string
	if contentType != "" {
		extra = map[string]string{"Content-Type": contentType}
	}
	hdr := SignHeaders(method, parsed.Host, canonicalURI, canonicalQS,
		c.AccessKey, c.SecretKey, payloadHash, c.region(), extra, c.now())

	targetURL := parsed.Scheme + "://" + parsed.Host + canonicalURI
	if canonicalQS != "" {
		targetURL += "?" + canonicalQS
	}
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header = hdr
	req.Host = parsed.Host
	if len(body) > 0 {
		req.ContentLength = int64(len(body))
	}

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("R2 %s request: %w", op, httpx.StripURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, truncated, err := httpx.ReadBounded(resp.Body, maxResponseXMLBytes)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("R2 %s read: %w", op, err)
	}
	if truncated {
		return resp.StatusCode, resp.Header, nil, fmt.Errorf("R2 %s response exceeded %dMiB", op, maxResponseXMLBytes>>20)
	}
	return resp.StatusCode, resp.Header, respBody, nil
}

func isRetryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests,
		http.StatusInternalServerError,
		http.StatusBadGateway,
		http.StatusServiceUnavailable,
		http.StatusGatewayTimeout:
		return true
	default:
		return false
	}
}

func retryWait(ctx context.Context, hdr http.Header, attempt int) bool {
	d := s3RetryBaseDelay << attempt
	if d > s3RetryMaxDelay || d <= 0 {
		d = s3RetryMaxDelay
	}
	if hdr != nil {
		if ra := strings.TrimSpace(hdr.Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
				rd := time.Duration(secs) * time.Second
				if rd > s3RetryMaxDelay {
					rd = s3RetryMaxDelay
				}
				d = rd
			}
		}
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (c *Client) doBytesRetry(
	ctx context.Context,
	op, method, canonicalURI, canonicalQS string,
	body []byte,
	contentType string,
) (int, http.Header, []byte, error) {
	for attempt := range maxS3Attempts {
		status, hdr, respBody, err := c.doBytes(ctx, op, method, canonicalURI, canonicalQS, body, contentType)
		if err != nil {
			return 0, nil, nil, err
		}
		if !isRetryableStatus(status) || attempt+1 >= maxS3Attempts {
			return status, hdr, respBody, nil
		}
		if !retryWait(ctx, hdr, attempt) {
			return status, hdr, respBody, ctx.Err()
		}
	}
	return 0, nil, nil, nil
}

func truncateErrBody(b []byte) string {
	s := string(b)
	if len(s) <= maxErrorBodyBytes {
		return s
	}
	end := 0
	for end < len(s) {
		_, size := utf8.DecodeRuneInString(s[end:])
		if end+size > maxErrorBodyBytes {
			break
		}
		end += size
	}
	return s[:end]
}

type listBucketResultXML struct {
	IsTruncated           string `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string `xml:"Key"`
		LastModified string `xml:"LastModified"`
		Size         string `xml:"Size"`
	} `xml:"Contents"`
}

// ListObjectsV2 lists all objects under prefix across paginated ListObjectsV2 calls.
// maxPages <= 0 defaults to 1000.
func (c *Client) ListObjectsV2(ctx context.Context, prefix string, maxPages int) ([]ObjectMeta, error) {
	if maxPages <= 0 {
		maxPages = defaultMaxListPages
	}
	canonicalURI := "/" + EncodeURI(c.Bucket, false)
	var token string
	var items []ObjectMeta
	for page := range maxPages {
		params := [][2]string{{"list-type", "2"}}
		if prefix != "" {
			params = append(params, [2]string{"prefix", prefix})
		}
		if token != "" {
			params = append(params, [2]string{"continuation-token", token})
		}
		qs := EncodeQueryParams(params)
		status, _, body, err := c.doBytesRetry(ctx, "ListObjectsV2", http.MethodGet, canonicalURI, qs, nil, "")
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, &HTTPError{StatusCode: status, Op: "ListObjectsV2", Body: truncateErrBody(body)}
		}
		var parsed listBucketResultXML
		if err := xml.Unmarshal(body, &parsed); err != nil {
			return nil, fmt.Errorf("R2 ListObjectsV2 XML decode: %w", err)
		}
		for _, obj := range parsed.Contents {
			key := obj.Key
			lmRaw := strings.TrimSpace(obj.LastModified)
			var sz int64
			if rawSz := strings.TrimSpace(obj.Size); rawSz != "" {
				parsedSz, perr := strconv.ParseInt(rawSz, 10, 64)
				if perr != nil {
					return nil, fmt.Errorf("R2 ListObjectsV2 invalid Size %q for key %q: %w", rawSz, key, perr)
				}
				sz = parsedSz
			}
			var lmUnix int64
			if lmRaw != "" {
				t, perr := parseS3Timestamp(lmRaw)
				if perr != nil {
					return nil, fmt.Errorf("R2 ListObjectsV2 invalid LastModified %q for key %q: %w", lmRaw, key, perr)
				}
				lmUnix = t.Unix()
			}
			items = append(items, ObjectMeta{
				Key:              key,
				Size:             sz,
				LastModifiedRaw:  lmRaw,
				LastModifiedUnix: lmUnix,
			})
		}
		trunc := strings.EqualFold(strings.TrimSpace(parsed.IsTruncated), "true")
		nextTok := strings.TrimSpace(parsed.NextContinuationToken)
		if !trunc {
			return items, nil
		}
		if nextTok == "" {
			return nil, errors.New("R2 ListObjectsV2 truncated without NextContinuationToken")
		}
		if page == maxPages-1 {
			return nil, fmt.Errorf("R2 ListObjectsV2 exceeded %d pages", maxPages)
		}
		token = nextTok
	}
	return items, nil
}

func parseS3Timestamp(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC(), nil
	}
	return time.Parse(time.RFC3339, raw)
}

func (c *Client) objectCanonicalURI(key string) string {
	return "/" + EncodeURI(c.Bucket, false) + "/" + EncodeURI(strings.TrimLeft(key, "/"), true)
}

func (c *Client) putSlice(
	ctx context.Context,
	op, canonicalURI, canonicalQS string,
	f *os.File,
	offset, length int64,
	contentType string,
) (int, http.Header, []byte, error) {
	parsed, err := NormalizeEndpoint(c.Endpoint)
	if err != nil {
		return 0, nil, nil, err
	}
	payloadHash, err := fileSliceSHA256(f, offset, length)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("hash slice: %w", err)
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return 0, nil, nil, err
	}
	var extra map[string]string
	if contentType != "" {
		extra = map[string]string{"Content-Type": contentType}
	}
	hdr := SignHeaders(http.MethodPut, parsed.Host, canonicalURI, canonicalQS,
		c.AccessKey, c.SecretKey, payloadHash, c.region(), extra, c.now())

	targetURL := parsed.Scheme + "://" + parsed.Host + canonicalURI
	if canonicalQS != "" {
		targetURL += "?" + canonicalQS
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, targetURL, io.LimitReader(f, length))
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header = hdr
	req.Host = parsed.Host
	req.ContentLength = length

	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("R2 %s request: %w", op, httpx.StripURLError(err))
	}
	defer func() { _ = resp.Body.Close() }()
	respBody, _, err := httpx.ReadBounded(resp.Body, 64<<10)
	if err != nil {
		return resp.StatusCode, resp.Header, nil, err
	}
	return resp.StatusCode, resp.Header, respBody, nil
}

type createMultipartUploadXML struct {
	UploadID string `xml:"UploadId"`
}

type completeMultipartPart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

type completeMultipartUploadXML struct {
	XMLName xml.Name                `xml:"CompleteMultipartUpload"`
	Parts   []completeMultipartPart `xml:"Part"`
}

func (c *Client) putSliceRetry(
	ctx context.Context,
	op, canonicalURI, canonicalQS string,
	f *os.File,
	offset, length int64,
	contentType string,
) (int, http.Header, []byte, error) {
	for attempt := range maxS3Attempts {
		status, hdr, body, err := c.putSlice(ctx, op, canonicalURI, canonicalQS, f, offset, length, contentType)
		if err != nil {
			return 0, nil, nil, err
		}
		if !isRetryableStatus(status) || attempt+1 >= maxS3Attempts {
			return status, hdr, body, nil
		}
		if !retryWait(ctx, hdr, attempt) {
			return status, hdr, body, ctx.Err()
		}
	}
	return 0, nil, nil, nil
}

// PutFile uploads filePath to key using single PutObject (<=50 MiB) or S3
// Multipart Upload (>50 MiB, 16 MiB parts, aborting on failure).
func (c *Client) PutFile(ctx context.Context, key, filePath, contentType string) (int64, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return 0, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	size := info.Size()
	if size <= 0 {
		return 0, errors.New("refusing to upload empty backup file")
	}

	canonicalURI := c.objectCanonicalURI(key)
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	if size <= c.multipartThreshold() {
		status, _, body, err := c.putSliceRetry(ctx, "PutObject", canonicalURI, "", f, 0, size, contentType)
		if err != nil {
			return 0, err
		}
		if status != http.StatusOK && status != http.StatusNoContent {
			return 0, &HTTPError{StatusCode: status, Op: "PutObject", Body: truncateErrBody(body)}
		}
		return size, nil
	}

	// Multipart upload
	initStatus, _, initBody, err := c.doBytesRetry(ctx, "CreateMultipartUpload", http.MethodPost, canonicalURI, "uploads=", nil, contentType)
	if err != nil {
		return 0, err
	}
	if initStatus != http.StatusOK && initStatus != http.StatusNoContent {
		return 0, &HTTPError{StatusCode: initStatus, Op: "CreateMultipartUpload", Body: truncateErrBody(initBody)}
	}
	var initRes createMultipartUploadXML
	if err := xml.Unmarshal(initBody, &initRes); err != nil {
		return 0, fmt.Errorf("R2 CreateMultipartUpload XML decode: %w", err)
	}
	uploadID := strings.TrimSpace(initRes.UploadID)
	if uploadID == "" {
		return 0, errors.New("R2 CreateMultipartUpload response missing UploadId")
	}

	abort := func() {
		qs := EncodeQueryParams([][2]string{{"uploadId", uploadID}})
		abortCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), abortTimeout)
		defer cancel()
		_, _, _, _ = c.doBytes(abortCtx, "AbortMultipartUpload", http.MethodDelete, canonicalURI, qs, nil, "")
	}

	partSize := c.multipartPartSize()
	var parts []completeMultipartPart
	var offset int64
	partNum := 1
	for offset < size {
		partLen := min(partSize, size-offset)
		qsPart := EncodeQueryParams([][2]string{
			{"partNumber", strconv.Itoa(partNum)},
			{"uploadId", uploadID},
		})
		pStatus, pHdr, pBody, err := c.putSliceRetry(ctx, fmt.Sprintf("UploadPart#%d", partNum), canonicalURI, qsPart, f, offset, partLen, "")
		if err != nil {
			abort()
			return 0, err
		}
		if pStatus != http.StatusOK && pStatus != http.StatusNoContent {
			abort()
			return 0, &HTTPError{StatusCode: pStatus, Op: fmt.Sprintf("UploadPart #%d", partNum), Body: truncateErrBody(pBody)}
		}
		etag := strings.TrimSpace(pHdr.Get("ETag"))
		if etag == "" {
			abort()
			return 0, fmt.Errorf("R2 UploadPart #%d missing ETag", partNum)
		}
		parts = append(parts, completeMultipartPart{PartNumber: partNum, ETag: etag})
		offset += partLen
		partNum++
	}

	compBytes, err := xml.Marshal(completeMultipartUploadXML{Parts: parts})
	if err != nil {
		abort()
		return 0, err
	}
	qsComp := EncodeQueryParams([][2]string{{"uploadId", uploadID}})
	cStatus, _, cBody, err := c.doBytes(ctx, "CompleteMultipartUpload", http.MethodPost, canonicalURI, qsComp, compBytes, "application/xml")
	if err != nil {
		abort()
		return 0, err
	}
	if cStatus != http.StatusOK && cStatus != http.StatusNoContent {
		abort()
		return 0, &HTTPError{StatusCode: cStatus, Op: "CompleteMultipartUpload", Body: truncateErrBody(cBody)}
	}
	// S3 CompleteMultipartUpload may return HTTP 200 with an XML <Error>
	// envelope if server-side assembly fails after headers are flushed.
	if cStatus == http.StatusOK || len(bytes.TrimSpace(cBody)) > 0 {
		var root struct {
			XMLName xml.Name
			Code    string `xml:"Code"`
			Message string `xml:"Message"`
		}
		if err := xml.Unmarshal(cBody, &root); err != nil {
			abort()
			return 0, fmt.Errorf("R2 CompleteMultipartUpload XML decode: %w", err)
		}
		if root.XMLName.Local == "Error" {
			abort()
			return 0, fmt.Errorf("R2 CompleteMultipartUpload S3 error (%s): %s",
				strings.TrimSpace(root.Code), strings.TrimSpace(root.Message))
		}
		if root.XMLName.Local != "CompleteMultipartUploadResult" {
			abort()
			return 0, fmt.Errorf("R2 CompleteMultipartUpload unexpected XML root %q", root.XMLName.Local)
		}
	}
	return size, nil
}

// GetFile downloads key to dstPath, returning bytes written.
func (c *Client) GetFile(ctx context.Context, key, dstPath string) (int64, error) {
	parsed, err := NormalizeEndpoint(c.Endpoint)
	if err != nil {
		return 0, err
	}
	canonicalURI := c.objectCanonicalURI(key)
	targetURL := parsed.Scheme + "://" + parsed.Host + canonicalURI

	for attempt := range maxS3Attempts {
		hdr := SignHeaders(http.MethodGet, parsed.Host, canonicalURI, "",
			c.AccessKey, c.SecretKey, EmptySHA256, c.region(), nil, c.now())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
		if err != nil {
			return 0, err
		}
		req.Header = hdr
		req.Host = parsed.Host

		resp, err := c.httpClient().Do(req)
		if err != nil {
			return 0, fmt.Errorf("R2 GetObject request: %w", httpx.StripURLError(err))
		}
		if resp.StatusCode != http.StatusOK {
			body, _, _ := httpx.ReadBounded(resp.Body, maxErrorBodyBytes)
			_ = resp.Body.Close()
			if isRetryableStatus(resp.StatusCode) && attempt+1 < maxS3Attempts {
				if !retryWait(ctx, resp.Header, attempt) {
					return 0, ctx.Err()
				}
				continue
			}
			return 0, &HTTPError{StatusCode: resp.StatusCode, Op: "GetObject", Body: truncateErrBody(body)}
		}
		out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			_ = resp.Body.Close()
			return 0, err
		}
		n, copyErr := io.Copy(out, resp.Body)
		closeErr := out.Close()
		_ = resp.Body.Close()
		if copyErr != nil {
			_ = os.Remove(dstPath)
			return 0, copyErr
		}
		if closeErr != nil {
			_ = os.Remove(dstPath)
			return 0, closeErr
		}
		return n, nil
	}
	return 0, nil
}

// DeleteObject deletes key and returns the HTTP status code.
func (c *Client) DeleteObject(ctx context.Context, key string) (int, string, error) {
	canonicalURI := c.objectCanonicalURI(key)
	status, _, body, err := c.doBytesRetry(ctx, "DeleteObject", http.MethodDelete, canonicalURI, "", nil, "")
	if err != nil {
		return 0, "", err
	}
	return status, truncateErrBody(body), nil
}
