package testhttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRequireRequestAndDecodeJSONBody(t *testing.T) {
	var rec HandlerErrorRecorder
	req := httptest.NewRequest(http.MethodPost, "/items", strings.NewReader(`{"k":"v"}`))
	req.Header.Set("Authorization", "Bearer tok")
	if !RequireRequest(httptest.NewRecorder(), req, &rec, http.MethodPost, "/items", "tok") {
		t.Fatalf("unexpected failure: %v", rec.Err())
	}
	var payload map[string]any
	if !DecodeJSONBody(httptest.NewRecorder(), req, &rec, &payload) || payload["k"] != "v" {
		t.Fatalf("decode failed: %v payload=%+v", rec.Err(), payload)
	}
	if RequireRequest(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/wrong", nil), &rec, http.MethodPost, "/items", "") {
		t.Fatal("expected path mismatch")
	}
	if RequireRequest(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/items", nil), &rec, http.MethodPost, "/items", "tok") {
		t.Fatal("expected missing auth error")
	}
	if DecodeJSONBody(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/items", strings.NewReader("{")), &rec, &payload) {
		t.Fatal("expected invalid json failure")
	}
	if rec.Err() == nil {
		t.Fatal("expected recorded handler errors")
	}
}

func TestHTTPFixtureServerBuilders(t *testing.T) {
	var captured map[string]any
	actionSrv := NewJSONActionServer(t, http.MethodPost, "/act", "sec", &captured, http.StatusCreated, `{"ok":true}`)
	req, err := http.NewRequest(http.MethodPost, actionSrv.URL+"/act", strings.NewReader(`{"n":1}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer sec")
	resp, err := actionSrv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || captured["n"] != float64(1) {
		t.Fatalf("status=%d captured=%+v", resp.StatusCode, captured)
	}

	twoRoute := NewTwoRouteGetServer(t, "/a", "alpha", "/b", "beta")
	for path, want := range map[string]string{"/a": "alpha", "/b": "beta"} {
		body := readHTTPTestBody(t, twoRoute.Client(), twoRoute.URL+path, "")
		if body != want {
			t.Fatalf("path %s = %q, want %q", path, body, want)
		}
	}

	pathOrErr := NewPathOrErrorServer(t, "/ok", "ready", http.StatusTeapot, "nope")
	if got := readHTTPTestBody(t, pathOrErr.Client(), pathOrErr.URL+"/ok", ""); got != "ready" {
		t.Fatalf("ok body = %q", got)
	}
	if resp, err := pathOrErr.Client().Get(pathOrErr.URL + "/bad"); err != nil || resp.StatusCode != http.StatusTeapot {
		t.Fatalf("err path status=%v err=%v", resp, err)
	} else {
		_ = resp.Body.Close()
	}

	authOK := NewAuthCatalogServer(t, http.StatusOK, map[string]string{"/sizes": `["s1"]`})
	if got := readHTTPTestBody(t, authOK.Client(), authOK.URL+"/sizes", "token"); got != `["s1"]` {
		t.Fatalf("catalog body = %q", got)
	}
	authErr := NewAuthCatalogServer(t, http.StatusUnauthorized, nil)
	if resp, err := authErr.Client().Get(authErr.URL + "/sizes"); err != nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("err auth status=%v err=%v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
}

func readHTTPTestBody(t *testing.T, client *http.Client, targetURL, bearer string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, targetURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
