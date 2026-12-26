//go:build conformance

package conformance_test

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	gwhttp "sigs.k8s.io/gateway-api/conformance/utils/http"
)

// TestGieExpectedResponseConcurrentMakeRequest verifies that pre-normalising
// ExpectedResponse before launching concurrent goroutines prevents the data
// race in gateway-api's gwhttp.MakeRequest (yumaitau/magpie-gateway#47).
func TestGieExpectedResponseConcurrentMakeRequest(t *testing.T) {
	expected := gwhttp.ExpectedResponse{
		Request: gwhttp.Request{
			Host:   "example.test",
			Path:   "/v1/completions",
			Method: http.MethodPost,
			Headers: map[string]string{
				"x-test": "value",
			},
			Body: `{"model":"test"}`,
		},
		Response: gwhttp.Response{
			StatusCode: http.StatusOK,
		},
		Namespace: "default",
	}

	// Pre-normalise once before concurrent readers start.
	_ = gwhttp.MakeRequest(t, &expected, "127.0.0.1:8080", "HTTP", "http")
	require.Contains(t, expected.Response.StatusCodes, http.StatusOK)

	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				req := gwhttp.MakeRequest(t, &expected, "127.0.0.1:8080", "HTTP", "http")
				if req.Method != http.MethodPost {
					t.Errorf("unexpected method: %s", req.Method)
				}
			}
		}()
	}
	wg.Wait()
}

// TestGiePatchScriptAppliesCleanly verifies that the GIE conformance patches
// stay in sync with the pinned module version in go.mod.
func TestGiePatchScriptAppliesCleanly(t *testing.T) {
	cwd, err := os.Getwd()
	require.NoError(t, err)
	repoRoot := filepath.Clean(filepath.Join(cwd, "..", "..", ".."))
	gomod := filepath.Join(repoRoot, "go.mod")
	script := filepath.Join(cwd, "gie-patches", "build-patched-module.sh")
	outDir := filepath.Join(t.TempDir(), "gie-patched")

	cmd := exec.Command(script, gomod, outDir)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "build-patched-module.sh failed: %s", string(out))
}
