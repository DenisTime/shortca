package acme

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

const (
	http01Timeout   = 10 * time.Second
	http01MaxBody   = 1 << 10
	http01Redirects = 10
)

// http01 fetches http://<domain>/.well-known/acme-challenge/<token> and
// compares it with the key authorization (RFC 8555 §8.3). Redirects are
// followed (at most 10, http only). With Options.HTTP01Address every
// connection goes to that address instead, Host header unchanged: the way
// a test cluster routes validation through its ingress.
func (s *Server) http01(ctx context.Context, domain, token, keyAuth string) error {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client := &http.Client{
		Timeout: http01Timeout,
		Transport: &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if s.o.HTTP01Address != "" {
					addr = s.o.HTTP01Address
				}
				return dialer.DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= http01Redirects {
				return fmt.Errorf("more than %d redirects", http01Redirects)
			}
			if req.URL.Scheme != "http" {
				return fmt.Errorf("redirect to %s is not followed (http only)", req.URL.Scheme)
			}
			if p := req.URL.Port(); p != "" && p != "80" {
				return fmt.Errorf("redirect to port %s is not followed (RFC 8555 §8.3: port 80 only)", p)
			}
			if net.ParseIP(req.URL.Hostname()) != nil {
				return fmt.Errorf("redirect to an IP address is not followed")
			}
			return nil
		},
	}
	url := "http://" + domain + "/.well-known/acme-challenge/" + token
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "shortca-validator")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("connection: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d", url, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, http01MaxBody+1))
	if err != nil {
		return fmt.Errorf("reading %s: %w", url, err)
	}
	if len(body) > http01MaxBody {
		return errors.New("challenge response is larger than 1 KiB")
	}
	// RFC 8555 §8.3: trailing whitespace is ignored.
	if got := strings.TrimRight(string(body), " \t\r\n"); got != keyAuth {
		return fmt.Errorf("the key authorization at %s does not match", url)
	}
	return nil
}
