// Command spike-uds-bridge is a SPIKE (EE-4315) Windows helper: WSL launches it
// via interop; it talks to the local UDS daemon over the pitch HTTP contract and
// prints a short-lived token package as one JSON line on stdout.
//
// Not production. Do not ship.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/user"
	"strings"
	"time"

	"github.com/snyk/go-application-framework/internal/spike/udshttp"
)

type tokenPackage struct {
	AccessToken    string `json:"access_token"`
	Expiry         string `json:"expiry"`
	APIURL         string `json:"api_url"`
	DaemonVersion  string `json:"daemon_version"`
	Profile        string `json:"profile"`
	WindowsUser    string `json:"windows_user"`
	WindowsUID     string `json:"windows_uid"`
	LatencyMS      int64  `json:"latency_ms"`
	SocketPath     string `json:"socket_path"`
	HelperIdentity string `json:"helper_identity"`
}

func main() {
	socket := flag.String("socket", "", "daemon Unix socket path (default: spike DefaultSocketPath)")
	profile := flag.String("profile", "default", "configuration profile name")
	expectVersion := flag.String("expect-version", udshttp.SpikeDaemonVersion, "required x-snyk-daemon-version value; empty skips the check")
	whoamiOnly := flag.Bool("whoami", false, "print Windows identity as JSON and exit (no daemon call)")
	flag.Parse()

	u, err := user.Current()
	if err != nil {
		fail("identity", err)
	}
	identity := fmt.Sprintf("%s (%s)", u.Username, u.Uid)

	if *whoamiOnly {
		if err = json.NewEncoder(os.Stdout).Encode(map[string]string{
			"windows_user":    u.Username,
			"windows_uid":     u.Uid,
			"helper_identity": identity,
		}); err != nil {
			fail("encode", err)
		}
		return
	}

	socketPath := *socket
	if socketPath == "" {
		socketPath = udshttp.DefaultSocketPath()
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	clientResp, err := udshttp.Get(ctx, socketPath, "/profiles/"+*profile+"/oauth/client_credentials/client")
	if err != nil {
		fail("client_route", err)
	}
	defer clientResp.Body.Close()
	if err = checkVersion(clientResp, *expectVersion); err != nil {
		fail("version", err)
	}
	clientBody, err := decodeMap(clientResp)
	if err != nil {
		fail("client_body", err)
	}

	assertResp, err := udshttp.Get(ctx, socketPath, "/profiles/"+*profile+"/oauth/client_credentials/assertion")
	if err != nil {
		fail("assertion_route", err)
	}
	defer assertResp.Body.Close()
	if err = checkVersion(assertResp, *expectVersion); err != nil {
		fail("version", err)
	}
	assertBody, err := decodeMap(assertResp)
	if err != nil {
		fail("assertion_body", err)
	}

	// Spike: mint a short-lived package for WSL without calling a real token server.
	// The assertion proves the daemon path; the access_token is dummy material.
	expiry := time.Now().UTC().Add(5 * time.Minute).Format(time.RFC3339)
	pkg := tokenPackage{
		AccessToken:    "spike-access-" + assertBody["assertion"],
		Expiry:         expiry,
		APIURL:         clientBody["api_url"],
		DaemonVersion:  clientResp.Header.Get(udshttp.DaemonVersionHeader),
		Profile:        *profile,
		WindowsUser:    u.Username,
		WindowsUID:     u.Uid,
		LatencyMS:      time.Since(start).Milliseconds(),
		SocketPath:     socketPath,
		HelperIdentity: identity,
	}
	if err = json.NewEncoder(os.Stdout).Encode(pkg); err != nil {
		fail("encode", err)
	}
}

func checkVersion(resp *http.Response, expect string) error {
	if expect == "" {
		return nil
	}
	got := resp.Header.Get(udshttp.DaemonVersionHeader)
	if !strings.EqualFold(got, expect) {
		return fmt.Errorf("daemon version %q does not match expected %q", got, expect)
	}
	if resp.StatusCode != http.StatusOK {
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 512))
		if readErr != nil {
			return fmt.Errorf("HTTP %d (and reading body failed: %w)", resp.StatusCode, readErr)
		}
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, body)
	}
	return nil
}

func decodeMap(resp *http.Response) (map[string]string, error) {
	var body map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		return nil, err
	}
	return body, nil
}

func fail(step string, err error) {
	fmt.Fprintf(os.Stderr, "spike-uds-bridge %s: %v\n", step, err)
	os.Exit(1)
}
