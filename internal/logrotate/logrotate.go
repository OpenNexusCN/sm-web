// Package logrotate implements small, dependency-free log rotation.
package logrotate

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Rotate renames (or copy-truncates) path and prunes old files.
// copyTruncate is used for logs held open by long-running Go services;
// nginx logs should use rename + USR1 instead.
func Rotate(path string, keep int, compress, copyTruncate bool) error {
	if keep < 1 {
		keep = 14
	}
	fi, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%s is a directory", path)
	}
	stamp := time.Now().Format("20060102T150405")
	dst := path + "." + stamp

	if copyTruncate {
		if err := copyTruncateFile(path, dst); err != nil {
			return err
		}
	} else {
		if err := os.Rename(path, dst); err != nil {
			return err
		}
	}
	if compress {
		if err := gzipFile(dst); err != nil {
			return err
		}
		dst += ".gz"
	}
	return prune(path, keep)
}

func copyTruncateFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Truncate(src, 0)
}

func gzipFile(path string) error {
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	zw := gzip.NewWriter(out)
	if _, err := io.Copy(zw, in); err != nil {
		_ = zw.Close()
		_ = out.Close()
		return err
	}
	if err := zw.Close(); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Remove(path)
}

func prune(path string, keep int) error {
	matches, err := filepath.Glob(path + ".*")
	if err != nil {
		return err
	}
	var files []string
	for _, m := range matches {
		if strings.HasPrefix(filepath.Base(m), filepath.Base(path)+".") {
			files = append(files, m)
		}
	}
	sort.Strings(files)
	if len(files) <= keep {
		return nil
	}
	for _, old := range files[:len(files)-keep] {
		if err := os.Remove(old); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}
