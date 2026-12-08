package llmguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
)

// Failure statuses returned by FailureKind. They match the judge statuses
// in pkg/domain (JudgeStatus*); llmguard does not import domain.
const (
	FailureUnavailable = "unavailable"
	FailureTimeout     = "timeout"
	FailureRefused     = "refused"
	FailureMalformed   = "malformed"
)

// classifiedError keeps the text of err and adds the kind of failure, so
// audit details read as before while the engine can still tell an outage
// from an unreadable answer.
type classifiedError struct {
	status string
	class  string
	err    error
}

func (e *classifiedError) Error() string { return e.err.Error() }
func (e *classifiedError) Unwrap() error { return e.err }

func classified(status, class string, err error) error {
	return &classifiedError{status: status, class: class, err: err}
}

// httpStatusFailure classifies a non-200 answer from a judge endpoint: a
// 4xx other than 408 and 429 means the endpoint declined this request; a
// 408, 429 or 5xx means it could not serve it now.
func httpStatusFailure(code int, err error) error {
	status := FailureUnavailable
	if code >= 400 && code < 500 && code != http.StatusRequestTimeout && code != http.StatusTooManyRequests {
		status = FailureRefused
	}
	return classified(status, fmt.Sprintf("http_%d", code), err)
}

// FailureKind names the kind of a classifier error: a status
// (unavailable, timeout, refused or malformed) and a short error class
// such as connection_refused or http_503. Neither carries the endpoint
// address or any response text.
func FailureKind(err error) (status, class string) {
	if err == nil {
		return "", ""
	}
	var ce *classifiedError
	if errors.As(err, &ce) {
		return ce.status, ce.class
	}
	var rs retryableStatus
	if errors.As(err, &rs) {
		return FailureUnavailable, fmt.Sprintf("http_%d", int(rs))
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return FailureTimeout, "deadline_exceeded"
	}
	if errors.Is(err, context.Canceled) {
		return FailureUnavailable, "canceled"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return FailureTimeout, "network_timeout"
	}
	if isConnRefused(err) {
		return FailureUnavailable, "connection_refused"
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return FailureUnavailable, "host_not_found"
	}
	if errors.As(err, &netErr) {
		return FailureUnavailable, "network_error"
	}
	if errors.Is(err, errSystemOneMalformed) {
		return FailureMalformed, "malformed_response"
	}
	return FailureUnavailable, "error"
}
