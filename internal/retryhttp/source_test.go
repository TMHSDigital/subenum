package retryhttp

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// TestLimitReader covers #521: the limit and a failed read are told apart,
// as the passive sources need to keep the names read before either.
func TestLimitReader(t *testing.T) {
	r := NewLimitReader(strings.NewReader("abcdef"), 4)
	if b, _ := io.ReadAll(r); string(b) != "abcd" || !r.Hit() || r.Err() != nil {
		t.Errorf("cut at 4: %q, hit %v, err %v", b, r.Hit(), r.Err())
	}
	r = NewLimitReader(strings.NewReader("ab"), 4)
	if b, _ := io.ReadAll(r); string(b) != "ab" || r.Hit() || r.Err() != nil {
		t.Errorf("short answer: %q, hit %v, err %v", b, r.Hit(), r.Err())
	}
	r = NewLimitReader(iotest.TimeoutReader(strings.NewReader("abcdef")), 100)
	_, _ = io.ReadAll(r)
	if r.Hit() || !errors.Is(r.Err(), iotest.ErrTimeout) {
		t.Errorf("failed read: hit %v, err %v", r.Hit(), r.Err())
	}
}

// TestLookupDefaults covers #521: the defaults every source applies.
func TestLookupDefaults(t *testing.T) {
	base, hc, ctx, cancel := Lookup(context.Background(), "", "https://default.test", nil, 0)
	defer cancel()
	deadline, ok := ctx.Deadline()
	if base != "https://default.test" || hc != http.DefaultClient || !ok || time.Until(deadline) > DefaultTimeout {
		t.Errorf("defaults: %q, %v, deadline %v %v", base, hc, deadline, ok)
	}
	mine := &http.Client{}
	base, hc, _, cancel2 := Lookup(context.Background(), "https://mine.test", "https://default.test", mine, time.Second)
	defer cancel2()
	if base != "https://mine.test" || hc != mine {
		t.Errorf("set values: %q, %v", base, hc)
	}
}
