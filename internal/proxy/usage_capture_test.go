package proxy

import (
	"fmt"
	"strings"
	"testing"
)

func TestUsageCaptureSSEHighWaterCompactionAndAllocationBound(t *testing.T) {
	paddingEvent := []byte("data: " + strings.Repeat("x", 120) + "\n\n") // 128 bytes per chunk
	finalEvent := []byte(fmt.Sprintf(
		"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"text\":%q}],\"usage\":{\"input_tokens\":321,\"output_tokens\":123}}}\n\n",
		strings.Repeat("word ", 5000), // ~25 KiB final SSE event
	))

	var lastCapture *usageCapture
	allocs := testing.AllocsPerRun(1, func() {
		capBuf := newUsageCapture(true)
		for i := 0; i < 20000; i++ {
			capBuf.Write(paddingEvent)
		}
		capBuf.Write(finalEvent)
		lastCapture = capBuf
	})

	if allocs > 100 {
		t.Fatalf("expected O(log N) buffer growth allocs <= 100 over 20k SSE chunks, got %.0f", allocs)
	}
	if lastCapture == nil {
		t.Fatal("expected captured buffer")
	}
	if len(lastCapture.buf) > 2*maxSSETailCaptureBytes {
		t.Fatalf("expected compacted len <= %d, got %d", 2*maxSSETailCaptureBytes, len(lastCapture.buf))
	}
	if cap(lastCapture.buf) > 4*maxSSETailCaptureBytes {
		t.Fatalf("expected bounded cap <= %d, got %d", 4*maxSSETailCaptureBytes, cap(lastCapture.buf))
	}
	u, err := parseOpenAIUsage(lastCapture.Bytes())
	if err != nil {
		t.Fatalf("parseOpenAIUsage failed: %v", err)
	}
	if u.InputTokens != 321 || u.OutputTokens != 123 {
		t.Fatalf("unexpected parsed usage: %+v", u)
	}
}
