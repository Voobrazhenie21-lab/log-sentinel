// Log Sentinel portable launcher. Run the bundled CPython in a temporary folder.
package main

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
)

//go:embed runtime.zip
var runtimeZip []byte

func launch() error {
	dir, err := os.MkdirTemp("", "LogSentinel-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	archive, err := zip.NewReader(bytes.NewReader(runtimeZip), int64(len(runtimeZip)))
	if err != nil {
		return err
	}
	for _, entry := range archive.File {
		path := filepath.FromSlash(entry.Name)
		if !filepath.IsLocal(path) {
			return fmt.Errorf("invalid package path")
		}
		dst := filepath.Join(dir, path)
		if err = os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return err
		}
		src, e := entry.Open()
		if e != nil {
			return e
		}
		buf, e := io.ReadAll(src)
		src.Close()
		if e != nil {
			return e
		}
		if err = os.WriteFile(dst, buf, 0600); err != nil {
			return err
		}
	}
	args := []string{"-B", "gui.py"}
	if len(os.Args) == 2 && os.Args[1] == "--no-browser" {
		args = append(args, "--no-browser")
	}
	proc := exec.Command(filepath.Join(dir, "python.exe"), args...)
	proc.Dir = dir
	proc.Stdin, proc.Stdout, proc.Stderr = os.Stdin, os.Stdout, os.Stderr
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, os.Interrupt)
	defer signal.Stop(ch)
	return proc.Run()
}
func main() {
	if err := launch(); err != nil {
		fmt.Println("Startup error:", err, "\nPress Enter to exit.")
		fmt.Scanln()
		os.Exit(1)
	}
}
