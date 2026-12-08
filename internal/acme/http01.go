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
	http01MaxHeader = 8 << 10
	http01Redirects = 10
)

// validationError carries two messages: a coarse one for the requester,
// and the cause, which only goes to the server log. The validator reaches
// into the internal network, so the requester must not learn addresses,
// resolver details or raw network errors from it.
type validationError struct {
	public string
	cause  error
}

func (e *validationError) Error() string { return e.public }
func (e *validationError) Unwrap() error { return e.cause }

// redirectError is a redirect the validator refused; its message is ours
// and names nothing the requester did not choose.
type redirectError struct{ msg string }

func (e *redirectError) Error() string { return e.msg }

// http01 fetches http://<domain>/.well-known/acme-challenge/<token> and
// compares it with the key authorization (RFC 8555 §8.3).
//
// What an account holder can make the validator do is narrow: a GET of
// exactly that path, on port 80, of a name they put in an order. Redirects
// are followed (at most 10) only to http, port 80, a host name (not an IP
// literal) and the same challenge path with no query, so a redirect cannot
// aim the request at another path or service. The response body is never
// returned to the requester.
//
// With Options.HTTP01Address every connection goes to that address
// instead, Host header unchanged: the way a test cluster routes validation
// through its ingress.
func (s *Server) http01(ctx context.Context, domain, token, keyAuth string) error {
	path := "/.well-known/acme-challenge/" + token
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	client := &http.Client{
		Timeout: s.validateTimeout,
		Transport: &http.Transport{
			Proxy:                  nil,
			DisableKeepAlives:      true,
			MaxResponseHeaderBytes: http01MaxHeader,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if s.o.HTTP01Address != "" {
					addr = s.o.HTTP01Address
				}
				return dialer.DialContext(ctx, network, addr)
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			switch {
			case len(via) >= http01Redirects:
				return &redirectError{fmt.Sprintf("more than %d redirects", http01Redirects)}
			case req.URL.Scheme != "http":
				return &redirectError{"a redirect to " + req.URL.Scheme + " is not followed (http only)"}
			case req.URL.Port() != "" && req.URL.Port() != "80":
				return &redirectError{"a redirect to another port is not followed (RFC 8555 §8.3: port 80 only)"}
			case net.ParseIP(req.URL.Hostname()) != nil:
				return &redirectError{"a redirect to an IP address is not followed"}
			case req.URL.Path != path || req.URL.RawQuery != "":
				return &redirectError{"a redirect off the challenge path is not followed"}
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+domain+path, nil)
	if err != nil {
		return &validationError{"bad validation request", err}
	}
	req.Header.Set("User-Agent", "shortca-validator")
	resp, err := client.Do(req)
	if err != nil {
		var re *redirectError
		var dns *net.DNSError
		var ne net.Error
		switch {
		case errors.As(err, &re):
			return &validationError{re.msg, err}
		case errors.As(err, &dns):
			return &validationError{domain + " does not resolve", err}
		case errors.As(err, &ne) && ne.Timeout():
			return &validationError{"no answer from " + domain + " in time", err}
		default:
			return &validationError{"could not connect to " + domain + " on port 80", err}
		}
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return &validationError{fmt.Sprintf("%s answered HTTP %d", domain, resp.StatusCode), nil}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, http01MaxBody+1))
	if err != nil {
		return &validationError{"reading the answer from " + domain + " failed", err}
	}
	if len(body) > http01MaxBody {
		return &validationError{"the challenge response is larger than 1 KiB", nil}
	}
	// RFC 8555 §8.3: trailing whitespace is ignored.
	if got := strings.TrimRight(string(body), " \t\r\n"); got != keyAuth {
		return &validationError{"the response does not match the key authorization", nil}
	}
	return nil
}
