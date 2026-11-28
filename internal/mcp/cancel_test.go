package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"testing"
	"time"

	"github.com/nlink-jp/mcp/client"
	"github.com/nlink-jp/opencti-lookup/internal/engine"
)

// waitingFile is stubEngine with a download that writes part of the body and
// then waits for its ctx, reporting how it ended.
type waitingFile struct {
	stubEngine
	cancelled chan error
}

func (w *waitingFile) FetchFile(ctx context.Context, h *engine.FileHandle, out io.Writer) (*engine.FileInfo, error) {
	_, _ = io.WriteString(out, "half of the")
	select {
	case <-ctx.Done():
		w.cancelled <- ctx.Err()
		return nil, ctx.Err()
	case <-time.After(5 * time.Second):
		w.cancelled <- nil
		return nil, errors.New("not cancelled")
	}
}

// A get_report_file cancelled mid-download (notifications/cancelled) stops
// the download and leaves nothing in the work directory: neither the file
// nor the temporary one it was written to.
func TestACancelledDownloadLeavesNothing(t *testing.T) {
	work := t.TempDir()
	eng := &waitingFile{cancelled: make(chan error, 1)}
	srv := serverWith(eng, t.TempDir())
	cl := openWith(t, func(ctx context.Context, in io.Reader, w io.Writer) error {
		return srv.Serve(ctx, in, w)
	}, client.Options{CancelNotice: true})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	args := json.RawMessage(`{"id":"84ec431c-fe0f","name":"a.pdf","work_dir":"` + work + `"}`)
	if _, err := cl.CallTool(ctx, ToolGetReportFile, args, nil); err == nil {
		t.Fatal("the cancelled call returned a result")
	}
	select {
	case err := <-eng.cancelled:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the download's ctx ended with %v, want context.Canceled", err)
		}
	case <-time.After(6 * time.Second):
		t.Fatal("the download never returned")
	}
	time.Sleep(200 * time.Millisecond) // the handler removing the temporary file
	left, err := os.ReadDir(work)
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 0 {
		t.Errorf("left in the work directory: %v", left)
	}
}
