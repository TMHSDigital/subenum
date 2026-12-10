package retryhttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"time"
)

// DefaultTimeout bounds one source lookup when its Timeout is 0.
const DefaultTimeout = 60 * time.Second

// Lookup applies a source's defaults (#521): base or else def as the
// endpoint, hc or else http.DefaultClient, and a context that ends after
// timeout, or DefaultTimeout when that is not positive. Call cancel when
// the lookup is done.
func Lookup(ctx context.Context, base, def string, hc *http.Client, timeout time.Duration) (string, *http.Client, context.Context, context.CancelFunc) {
	if base == "" {
		base = def
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	return base, hc, ctx, cancel
}

// LimitReader reads at most n bytes of an answer, and says whether the
// limit cut it short and whether a read failed midway, so a source can
// keep the names read before either (#251, #409, #521).
type LimitReader struct {
	r   io.Reader
	n   int64
	hit bool
	err error
}

// NewLimitReader returns a reader of at most n bytes of r.
func NewLimitReader(r io.Reader, n int64) *LimitReader { return &LimitReader{r: r, n: n} }

func (l *LimitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		l.hit = true
		return 0, io.EOF
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	if err != nil && !errors.Is(err, io.EOF) {
		l.err = err
	}
	return n, err
}

// Hit reports whether reading stopped at the limit. An answer of exactly n
// bytes counts too: it cannot be told from a longer one without reading on.
func (l *LimitReader) Hit() bool { return l.hit }

// Err is the read error other than io.EOF that ended the answer, such as a
// timeout, or nil.
func (l *LimitReader) Err() error { return l.err }
