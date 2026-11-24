package format

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadTemplateFileRejectsSymlink(t *testing.T) {

	t.Parallel()

	dir := t.TempDir()
	target := filepath.Join(dir, "secret.txt")
	if err := os.WriteFile(target, []byte("sensitive-content"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}

	link := filepath.Join(dir, "leak.tmpl")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}

	if _, err := LoadTemplateFile(link); !errors.Is(err, ErrInvalidTemplate) {
		t.Fatalf("LoadTemplateFile(symlink) err = %v, want ErrInvalidTemplate", err)
	}

	if _, err := LoadTemplateDir(dir); !errors.Is(err, ErrInvalidTemplate) {
		t.Fatalf("LoadTemplateDir(with symlink) err = %v, want ErrInvalidTemplate", err)
	}
}
