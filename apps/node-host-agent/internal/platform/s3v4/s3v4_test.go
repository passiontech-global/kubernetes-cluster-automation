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
			w.WriteHeader(http.StatusOK)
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
