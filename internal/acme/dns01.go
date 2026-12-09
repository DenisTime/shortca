package acme

import "context"

// dns01 is not implemented yet.
func (s *Server) dns01(ctx context.Context, domain, keyAuth string) error {
	return &validationError{"dns-01 validation is not available yet", nil}
}
