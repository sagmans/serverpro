package testhttp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// RequireRequest checks the incoming HTTP method, path, and optional Bearer token.
func RequireRequest(w http.ResponseWriter, r *http.Request, recorder *HandlerErrorRecorder, method, path, bearer string) bool {
	if r.Method != method || r.URL.Path != path {
		recorder.Record(w, "unexpected %s %s", r.Method, r.URL.Path)
		return false
	}
	if bearer != "" && r.Header.Get("Authorization") != "Bearer "+bearer {
		recorder.Record(w, "missing or unexpected authorization header")
		return false
	}
	return true
}

// DecodeJSONBody unmarshals the request JSON payload and records any parse failure on recorder.
func DecodeJSONBody(w http.ResponseWriter, r *http.Request, recorder *HandlerErrorRecorder, dst any) bool {
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		recorder.Record(w, "decode request: %v", err)
		return false
	}
	return true
}

// NewRecordedServer starts an HTTP test server passing a HandlerErrorRecorder and auto-checking on cleanup.
func NewRecordedServer(t testing.TB, handler func(w http.ResponseWriter, r *http.Request, recorder *HandlerErrorRecorder)) *httptest.Server {
	t.Helper()
	recorder := NewHandlerErrorRecorder(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler(w, r, recorder)
	}))
	t.Cleanup(func() {
		srv.Close()
		recorder.Check()
	})
	return srv
}

// NewJSONActionServer starts a test HTTP server asserting method, path, optional Bearer token,
// optional JSON body capture, and returning the given response status and JSON payload.
func NewJSONActionServer(t testing.TB, method, path, bearer string, captured *map[string]any, status int, response string) *httptest.Server {
	t.Helper()
	return NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, recorder *HandlerErrorRecorder) {
		if !RequireRequest(w, r, recorder, method, path, bearer) {
			return
		}
		if captured != nil && !DecodeJSONBody(w, r, recorder, captured) {
			return
		}
		if status != 0 && status != http.StatusOK {
			w.WriteHeader(status)
		}
		if response != "" {
			_, _ = w.Write([]byte(response))
		}
	})
}

// NewTwoRouteGetServer serves two fixed GET paths and fails the test on any other route.
func NewTwoRouteGetServer(t testing.TB, pathA, bodyA, pathB, bodyB string) *httptest.Server {
	t.Helper()
	return NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, recorder *HandlerErrorRecorder) {
		switch r.URL.Path {
		case pathA:
			_, _ = w.Write([]byte(bodyA))
		case pathB:
			_, _ = w.Write([]byte(bodyB))
		default:
			recorder.Record(w, "unexpected %s %s", r.Method, r.URL.Path)
		}
	})
}

// NewPathOrErrorServer returns okBody on okPath and an HTTP error otherwise.
func NewPathOrErrorServer(t testing.TB, okPath, okBody string, status int, errBody string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == okPath {
			_, _ = w.Write([]byte(okBody))
			return
		}
		http.Error(w, errBody, status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// NewAuthCatalogServer serves fixed catalog routes when Bearer auth is present and returns status errors otherwise.
func NewAuthCatalogServer(t testing.TB, status int, routes map[string]string) *httptest.Server {
	t.Helper()
	return NewRecordedServer(t, func(w http.ResponseWriter, r *http.Request, recorder *HandlerErrorRecorder) {
		if status != http.StatusOK {
			http.Error(w, "bad "+r.Header.Get("Authorization"), status)
			return
		}
		if r.Header.Get("Authorization") != "Bearer token" {
			recorder.Record(w, "missing auth header: %s", r.Header.Get("Authorization"))
			return
		}
		if body, ok := routes[r.URL.Path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		recorder.Record(w, "unexpected path %s", r.URL.Path)
	})
}
