package registry

import (
	"archive/tar"
	"bytes"
	"io"
	"path/filepath"
	"strings"
)

func extractFromTar(r io.Reader, targetPath string) ([]byte, bool, error) {
	tr := tar.NewReader(r)
	target := strings.TrimPrefix(targetPath, "/")

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, false, err
		}

		name := strings.TrimPrefix(hdr.Name, "./")
		if name == target || name == targetPath {
			if hdr.Size > 10*1024*1024 { // 10MB limit
				return nil, true, nil
			}
			var buf bytes.Buffer
			if _, err := io.Copy(&buf, tr); err != nil {
				return nil, false, err
			}
			return buf.Bytes(), true, nil
		}
	}
	return nil, false, nil
}

func extractAllFromTar(r io.Reader, predicate func(string) bool) (map[string][]byte, error) {
	result := make(map[string][]byte)
	tr := tar.NewReader(r)

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			continue
		}

		name := strings.TrimPrefix(hdr.Name, "./")
		fullPath := "/" + name

		if hdr.Typeflag == tar.TypeReg && predicate(fullPath) {
			if hdr.Size > 1*1024*1024 { // 1MB limit per file
				continue
			}
			var buf bytes.Buffer
			lr := &io.LimitedReader{R: tr, N: 1 * 1024 * 1024}
			if _, err := io.Copy(&buf, lr); err != nil {
				continue
			}
			result[fullPath] = buf.Bytes()
		}
	}
	return result, nil
}

// IsTextFile returns true for common text-based file extensions
func IsTextFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	textExts := map[string]bool{
		".py": true, ".js": true, ".ts": true, ".go": true, ".rb": true,
		".php": true, ".java": true, ".sh": true, ".bash": true, ".env": true,
		".conf": true, ".config": true, ".ini": true, ".yaml": true, ".yml": true,
		".json": true, ".toml": true, ".xml": true, ".properties": true,
		".txt": true, ".cfg": true, ".pem": true, ".key": true, ".crt": true,
		".p12": true, ".pfx": true, ".jks": true, "": true,
	}
	return textExts[ext]
}

// IsExecutable returns true for files that might be executables
func IsExecutable(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	execNames := map[string]bool{
		"xmrig": true, "minerd": true, "cpuminer": true, "cgminer": true,
		"ethminer": true, "claymore": true, "cryptonight": true,
	}
	if execNames[base] {
		return true
	}
	ext := strings.ToLower(filepath.Ext(path))
	execExts := map[string]bool{"": true, ".sh": true, ".bash": true, ".bin": true, ".elf": true}
	return execExts[ext]
}
