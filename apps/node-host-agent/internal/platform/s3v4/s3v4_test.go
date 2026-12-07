package s3v4

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSignHeadersAWSVectorAndCanonicalEncoding(t *testing.T) {
	now := time.Date(2026, 12, 3, 1, 2, 3, 0, time.UTC)
	qs := EncodeQueryParams([][2]string{
		{"prefix", "nonprod/kine/"},
		{"list-type", "2"},
	})
	if qs != "list-type=2&prefix=nonprod%2Fkine%2F" {
		t.Fatalf("EncodeQueryParams = %q", qs)
	}
	hdr := SignHeaders(http.MethodGet, "example.r2.cloudflarestorage.com",
		"/my-bucket", qs, "AKIAEXAMPLE", "secret-key", EmptySHA256, "auto", nil, now)
	if hdr.Get("x-amz-date") != "20261203T010203Z" {
		t.Fatalf("x-amz-date = %q", hdr.Get("x-amz-date"))
	}
	auth := hdr.Get("Authorization")
	if !strings.HasPrefix(auth, "AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261203/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=") {
		t.Fatalf("unexpected Authorization header: %q", auth)
	}
	if got := EncodeURI("a/b c~d", true); got != "a/b%20c~d" {
		t.Fatalf("EncodeURI keepSlash=true = %q", got)
	}
}

type mockS3Obj struct {
	data []byte
	lm   string
}

type mockS3Server struct {
	mu          sync.Mutex
	objects     map[string]mockS3Obj
	uploads     map[string]map[int][]byte
	aborted     []string
	failPartNum int
	pageSize    int
	lastMethods []string
	authHeaders []string
}

func newMockS3Server() *mockS3Server {
	return &mockS3Server{
		objects:  map[string]mockS3Obj{},
		uploads:  map[string]map[int][]byte{},
		pageSize: 100,
	}
}

func (m *mockS3Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	m.lastMethods = append(m.lastMethods, r.Method+" "+r.URL.Path)
	m.authHeaders = append(m.authHeaders, r.Header.Get("Authorization"))
	m.mu.Unlock()

	q := r.URL.Query()
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
	key := ""
	if len(parts) == 2 {
		key = parts[1]
	}

	switch r.Method {
	case http.MethodGet:
		if q.Get("list-type") == "2" {
			prefix := q.Get("prefix")
			tok := q.Get("continuation-token")
			m.mu.Lock()
			var matched []string
			for k := range m.objects {
				if strings.HasPrefix(k, prefix) {
					matched = append(matched, k)
				}
			}
			// deterministic order
			for i := range matched {
				for j := i + 1; j < len(matched); j++ {
					if matched[j] < matched[i] {
						matched[i], matched[j] = matched[j], matched[i]
					}
				}
			}
			start := 0
			if tok != "" {
				_, _ = fmt.Sscanf(tok, "%d", &start)
			}
			end := min(start+m.pageSize, len(matched))
			isTrunc := end < len(matched)
			var xmlBuf strings.Builder
			xmlBuf.WriteString(`<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`)
			fmt.Fprintf(&xmlBuf, `<IsTruncated>%t</IsTruncated>`, isTrunc)
			if isTrunc {
				fmt.Fprintf(&xmlBuf, `<NextContinuationToken>%d</NextContinuationToken>`, end)
			}
			for _, k := range matched[start:end] {
				o := m.objects[k]
				fmt.Fprintf(&xmlBuf, `<Contents><Key>%s</Key><LastModified>%s</LastModified><Size>%d</Size></Contents>`,
					k, o.lm, len(o.data))
			}
			xmlBuf.WriteString(`</ListBucketResult>`)
			m.mu.Unlock()
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(xmlBuf.String()))
			return
		}
		m.mu.Lock()
		obj, ok := m.objects[key]
		m.mu.Unlock()
		if !ok {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_, _ = w.Write(obj.data)

	case http.MethodPost:
		if _, ok := q["uploads"]; ok {
			uid := "up-123"
			m.mu.Lock()
			m.uploads[uid] = map[int][]byte{}
			m.mu.Unlock()
			_, _ = fmt.Fprintf(w, `<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>`, uid)
			return
		}
		if uid := q.Get("uploadId"); uid != "" {
			body, _ := io.ReadAll(r.Body)
			var comp completeMultipartUploadXML
			if err := xml.Unmarshal(body, &comp); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			m.mu.Lock()
			up := m.uploads[uid]
			var merged []byte
			for _, p := range comp.Parts {
				merged = append(merged, up[p.PartNumber]...)
			}
			m.objects[key] = mockS3Obj{data: merged, lm: "2026-12-03T01:00:00.000Z"}
			delete(m.uploads, uid)
			m.mu.Unlock()
			w.Header().Set("Content-Type", "application/xml")
			_, _ = fmt.Fprintf(w, `<CompleteMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Bucket>test-bucket</Bucket><Key>%s</Key><ETag>"comp-etag"</ETag></CompleteMultipartUploadResult>`, key)
			return
		}

	case http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		sum := sha256.Sum256(body)
		if got := r.Header.Get("x-amz-content-sha256"); got != hex.EncodeToString(sum[:]) {
			http.Error(w, "sha256 mismatch", http.StatusBadRequest)
			return
		}
		if uid := q.Get("uploadId"); uid != "" {
			var partNum int
			_, _ = fmt.Sscanf(q.Get("partNumber"), "%d", &partNum)
			m.mu.Lock()
			fail := m.failPartNum > 0 && partNum == m.failPartNum
			if !fail {
				m.uploads[uid][partNum] = body
			}
			m.mu.Unlock()
			if fail {
				http.Error(w, "simulated part error", http.StatusInternalServerError)
				return
			}
			w.Header().Set("ETag", fmt.Sprintf(`"etag-%d"`, partNum))
			w.WriteHeader(http.StatusOK)
			return
		}
		m.mu.Lock()
		m.objects[key] = mockS3Obj{data: body, lm: "2026-12-03T01:00:00.000Z"}
		m.mu.Unlock()
		w.WriteHeader(http.StatusOK)

	case http.MethodDelete:
		if uid := q.Get("uploadId"); uid != "" {
			m.mu.Lock()
			m.aborted = append(m.aborted, uid)
			delete(m.uploads, uid)
			m.mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		m.mu.Lock()
		_, ok := m.objects[key]
		delete(m.objects, key)
		m.mu.Unlock()
		if ok {
			w.WriteHeader(http.StatusNoContent)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}
}

func TestClientPutListGetDeleteAndMultipart(t *testing.T) {
	mock := newMockS3Server()
	mock.pageSize = 2
	srv := httptest.NewServer(mock)
	defer srv.Close()

	c := &Client{
		Endpoint:           srv.URL,
		Bucket:             "test-bucket",
		AccessKey:          "ak",
		SecretKey:          "sk",
		MultipartThreshold: 100,
		MultipartPartSize:  40,
	}

	dir := t.TempDir()
	smallFile := filepath.Join(dir, "small.bin")
	if err := os.WriteFile(smallFile, []byte("hello-r2-small"), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := c.PutFile(t.Context(), "nonprod/kine/small.dump.age", smallFile, "application/octet-stream")
	if err != nil || n != 14 {
		t.Fatalf("PutFile small = (%d, %v)", n, err)
	}

	// Multipart upload (>100 bytes)
	bigData := strings.Repeat("ABCD", 30) // 120 bytes -> 3 parts of 40
	bigFile := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(bigFile, []byte(bigData), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err = c.PutFile(t.Context(), "nonprod/kine/big.dump.age", bigFile, "")
	if err != nil || n != 120 {
		t.Fatalf("PutFile multipart = (%d, %v)", n, err)
	}

	// Add a 3rd object to force pagination across 2 pages (pageSize=2)
	if _, err := c.PutFile(t.Context(), "nonprod/kine/third.dump.age", smallFile, ""); err != nil {
		t.Fatal(err)
	}
	objs, err := c.ListObjectsV2(t.Context(), "nonprod/kine/", 10)
	if err != nil {
		t.Fatalf("ListObjectsV2: %v", err)
	}
	if len(objs) != 3 {
		t.Fatalf("ListObjectsV2 len = %d, want 3", len(objs))
	}

	// GetFile roundtrip on multipart object
	dlPath := filepath.Join(dir, "dl.bin")
	gotN, err := c.GetFile(t.Context(), "nonprod/kine/big.dump.age", dlPath)
	if err != nil || gotN != 120 {
		t.Fatalf("GetFile = (%d, %v)", gotN, err)
	}
	gotBytes, err := os.ReadFile(dlPath)
	if err != nil || string(gotBytes) != bigData {
		t.Fatalf("downloaded content mismatch")
	}

	// DeleteObject
	st, _, err := c.DeleteObject(t.Context(), "nonprod/kine/small.dump.age")
	if err != nil || st != http.StatusNoContent {
		t.Fatalf("DeleteObject = (%d, %v)", st, err)
	}

	// Multipart abort on part 2 error
	mock.failPartNum = 2
	_, err = c.PutFile(t.Context(), "nonprod/kine/fail.dump.age", bigFile, "")
	if err == nil {
		t.Fatal("expected multipart error on part 2 failure")
	}
	mock.mu.Lock()
	abortedLen := len(mock.aborted)
	mock.mu.Unlock()
	if abortedLen != 1 {
		t.Fatalf("aborted uploads = %d, want 1", abortedLen)
	}
}

func TestClientCachesDefaultHTTPClientAndRejectsComplete200Error(t *testing.T) {
	c := &Client{Endpoint: "https://example.invalid", Bucket: "b", AccessKey: "ak", SecretKey: "sk"}
	hc1 := c.httpClient()
	hc2 := c.httpClient()
	if hc1 == nil || hc1 != hc2 {
		t.Fatalf("expected cached default *http.Client, got %p vs %p", hc1, hc2)
	}
	c.CloseIdleConnections()
	var nilClient *Client
	nilClient.CloseIdleConnections()

	var abortCount int
	var mode string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch r.Method {
		case http.MethodPost:
			if _, ok := q["uploads"]; ok {
				_, _ = w.Write([]byte(`<InitiateMultipartUploadResult><UploadId>u-err</UploadId></InitiateMultipartUploadResult>`))
				return
			}
			if q.Get("uploadId") != "" {
				w.WriteHeader(http.StatusOK)
				switch mode {
				case "error":
					_, _ = w.Write([]byte(`<Error><Code>InternalError</Code><Message>assembly failed</Message></Error>`))
				case "empty":
					// empty 200 body
				case "unexpected":
					_, _ = w.Write([]byte(`<OtherResult/>`))
				}
				return
			}
		case http.MethodPut:
			w.Header().Set("ETag", `"etag-1"`)
			w.WriteHeader(http.StatusOK)
			return
		case http.MethodDelete:
			abortCount++
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "unexpected", http.StatusBadRequest)
	}))
	defer srv.Close()

	dir := t.TempDir()
	f := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(f, []byte(strings.Repeat("X", 120)), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &Client{
		Endpoint:           srv.URL,
		Bucket:             "b",
		AccessKey:          "ak",
		SecretKey:          "sk",
		MultipartThreshold: 50,
		MultipartPartSize:  60,
	}
	defer client.CloseIdleConnections()

	for _, tc := range []struct {
		mode    string
		wantSub string
	}{
		{"error", "assembly failed"},
		{"empty", "XML decode"},
		{"unexpected", "unexpected XML root"},
	} {
		mode = tc.mode
		abortCount = 0
		_, err := client.PutFile(t.Context(), "k", f, "")
		if err == nil || !strings.Contains(err.Error(), tc.wantSub) {
			t.Fatalf("mode %s: got err=%v, want substring %q", tc.mode, err, tc.wantSub)
		}
		if abortCount != 1 {
			t.Fatalf("mode %s: abortCount=%d, want 1", tc.mode, abortCount)
		}
	}
}

func TestEncodeQueryParamsEncodesBeforeSorting(t *testing.T) {
	// '/' (0x2F) > '-' (0x2D) raw, but "%2F" ('%' 0x25) < '-' (0x2D) after SigV4 encoding.
	got := EncodeQueryParams([][2]string{
		{"a-b", "1"},
		{"a/b", "2"},
	})
	want := "a%2Fb=2&a-b=1"
	if got != want {
		t.Fatalf("EncodeQueryParams = %q, want %q", got, want)
	}
}

func TestListAllRejectsMalformedSizeAndModTimeAndRetries429(t *testing.T) {
	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		if r.URL.Query().Get("prefix") == "badsize/" {
			_, _ = w.Write([]byte(`<ListBucketResult><Contents><Key>badsize/a</Key><Size>not-int</Size></Contents></ListBucketResult>`))
			return
		}
		if r.URL.Query().Get("prefix") == "badtime/" {
			_, _ = w.Write([]byte(`<ListBucketResult><Contents><Key>badtime/a</Key><Size>1</Size><LastModified>not-rfc3339</LastModified></Contents></ListBucketResult>`))
			return
		}
		_, _ = w.Write([]byte(`<ListBucketResult><Contents><Key>ok/a</Key><Size>5</Size><LastModified>2026-12-03T01:02:03Z</LastModified></Contents></ListBucketResult>`))
	}))
	defer srv.Close()

	client := &Client{Endpoint: srv.URL, Bucket: "b", AccessKey: "ak", SecretKey: "sk"}
	defer client.CloseIdleConnections()

	objs, err := client.ListObjectsV2(t.Context(), "ok/", 0)
	if err != nil || len(objs) != 1 || attempts != 2 {
		t.Fatalf("ListObjectsV2 ok with 429 retry: objs=%+v err=%v attempts=%d", objs, err, attempts)
	}
	if _, err := client.ListObjectsV2(t.Context(), "badsize/", 0); err == nil {
		t.Fatal("expected error for malformed XML <Size>")
	}
	if _, err := client.ListObjectsV2(t.Context(), "badtime/", 0); err == nil {
		t.Fatal("expected error for malformed XML <LastModified>")
	}
}
