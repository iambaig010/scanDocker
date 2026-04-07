package registry

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/authn"
)

// Config holds registry authentication configuration
type Config struct {
	URL      string
	Username string
	Password string
}

// ImageManifest holds parsed image metadata
type ImageManifest struct {
	Digest      string
	LayerCount  int
	SizeBytes   int64
	SizeHuman   string
	OS          string
	Arch        string
	Created     time.Time
	Author      string
	Labels      map[string]string
	Env         []string
	Entrypoint  []string
	Cmd         []string
	User        string
	ExposedPorts map[string]struct{}
	Volumes     map[string]struct{}
	WorkDir     string
	Config      *v1.ConfigFile
	Layers      []LayerInfo
}

// LayerInfo holds per-layer metadata
type LayerInfo struct {
	Digest    string
	Size      int64
	CreatedBy string
	IsEmpty   bool
}

// PullImage pulls an image from a registry and returns the image and manifest
func PullImage(imageRef string, cfg *Config) (v1.Image, *ImageManifest, error) {
	// Parse reference
	refStr := imageRef
	if cfg != nil && cfg.URL != "" && !strings.Contains(imageRef, cfg.URL) {
		refStr = cfg.URL + "/" + imageRef
	}

	ref, err := name.ParseReference(refStr)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid image reference %q: %w", refStr, err)
	}

	// Setup auth
	authOpt := remote.WithAuthFromKeychain(authn.DefaultKeychain)
	if cfg != nil && cfg.Username != "" {
		authOpt = remote.WithAuth(&authn.Basic{
			Username: cfg.Username,
			Password: cfg.Password,
		})
	}

	// Pull image
	img, err := remote.Image(ref, authOpt)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to pull %q: %w", refStr, err)
	}

	manifest, err := buildManifest(img)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to parse manifest: %w", err)
	}

	return img, manifest, nil
}

func buildManifest(img v1.Image) (*ImageManifest, error) {
	m := &ImageManifest{
		Labels:       make(map[string]string),
		ExposedPorts: make(map[string]struct{}),
		Volumes:      make(map[string]struct{}),
	}

	// Digest
	digest, err := img.Digest()
	if err == nil {
		m.Digest = digest.String()
	}

	// Config file
	cf, err := img.ConfigFile()
	if err != nil {
		return nil, fmt.Errorf("failed to get config: %w", err)
	}
	m.Config = cf

	if cf != nil {
		m.OS = cf.OS
		m.Arch = cf.Architecture
		m.Created = cf.Created.Time
		m.Author = cf.Author

		m.User = cf.Config.User
		m.WorkDir = cf.Config.WorkingDir
		m.Entrypoint = cf.Config.Entrypoint
		m.Cmd = cf.Config.Cmd
		m.Env = cf.Config.Env

		for k, v := range cf.Config.Labels {
			m.Labels[k] = v
		}
		// ExposedPorts keys are nat.Port (a string typedef like "80/tcp") — strip the proto suffix
		for p := range cf.Config.ExposedPorts {
			port := string(p)
			if idx := strings.Index(port, "/"); idx != -1 {
				port = port[:idx]
			}
			m.ExposedPorts[port] = struct{}{}
		}
		for v := range cf.Config.Volumes {
			m.Volumes[v] = struct{}{}
		}
	}

	// Layers
	layers, err := img.Layers()
	if err != nil {
		return nil, fmt.Errorf("failed to get layers: %w", err)
	}

	m.LayerCount = len(layers)
	for i, layer := range layers {
		li := LayerInfo{}
		d, err := layer.Digest()
		if err == nil {
			li.Digest = d.String()
		}
		size, err := layer.Size()
		if err == nil {
			li.Size = size
			m.SizeBytes += size
		}
		if cf != nil && i < len(cf.History) {
			li.CreatedBy = cf.History[i].CreatedBy
			li.IsEmpty = cf.History[i].EmptyLayer
		}
		m.Layers = append(m.Layers, li)
	}

	m.SizeHuman = humanizeBytes(m.SizeBytes)
	return m, nil
}

// ExtractFileContent reads a file from an image layer by path
func ExtractFileContent(img v1.Image, filePath string) ([]byte, error) {
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}

	// Walk layers in reverse (newest first)
	for i := len(layers) - 1; i >= 0; i-- {
		rc, err := layers[i].Uncompressed()
		if err != nil {
			continue
		}
		content, found, err := extractFromTar(rc, filePath)
		rc.Close()
		if err == nil && found {
			return content, nil
		}
	}
	return nil, fmt.Errorf("file %q not found in image", filePath)
}

// ExtractAllFiles returns a map of file path -> content for files matching predicate.
// Uses parallel layer extraction with a worker pool for speed.
func ExtractAllFiles(img v1.Image, predicate func(string) bool) (map[string][]byte, error) {
	layers, err := img.Layers()
	if err != nil {
		return nil, err
	}

	type layerResult struct {
		files map[string][]byte
	}

	results := make([]layerResult, len(layers))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 3) // max 3 concurrent decompressions

	for i, layer := range layers {
		wg.Add(1)
		go func(idx int, l v1.Layer) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			rc, err := l.Uncompressed()
			if err != nil {
				return
			}
			files, _ := extractAllFromTar(rc, predicate)
			rc.Close()
			results[idx] = layerResult{files: files}
		}(i, layer)
	}
	wg.Wait()

	result := make(map[string][]byte)
	for _, r := range results {
		for k, v := range r.files {
			result[k] = v
		}
	}
	return result, nil
}

// GetEnvironmentVariables returns all env vars from image config
func GetEnvironmentVariables(manifest *ImageManifest) map[string]string {
	envMap := make(map[string]string)
	for _, env := range manifest.Env {
		parts := strings.SplitN(env, "=", 2)
		if len(parts) == 2 {
			envMap[parts[0]] = parts[1]
		} else {
			envMap[parts[0]] = ""
		}
	}
	return envMap
}

// GetInstalledPackages attempts to extract package lists from common package managers
func GetInstalledPackages(img v1.Image) ([]Package, error) {
	var packages []Package

	// Try dpkg (Debian/Ubuntu)
	dpkgData, err := ExtractFileContent(img, "/var/lib/dpkg/status")
	if err == nil {
		packages = append(packages, parseDpkgStatus(dpkgData)...)
	}

	// Try apk (Alpine)
	apkData, err := ExtractFileContent(img, "/lib/apk/db/installed")
	if err == nil {
		packages = append(packages, parseApkInstalled(apkData)...)
	}

	// Try rpm (RHEL/CentOS)
	// RPM DB is binary; try rpmdb or packages file
	rpmData, err := ExtractFileContent(img, "/var/lib/rpm/Packages")
	if err == nil && len(rpmData) > 0 {
		packages = append(packages, Package{
			Name:    "rpm-database",
			Version: "present",
			Manager: "rpm",
		})
		_ = rpmData
	}

	return packages, nil
}

// Package represents an installed package in a container
type Package struct {
	Name    string
	Version string
	Manager string
	Source  string
	Arch    string
}

func parseDpkgStatus(data []byte) []Package {
	var packages []Package
	var current Package
	current.Manager = "dpkg"

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Package: ") {
			if current.Name != "" {
				packages = append(packages, current)
				current = Package{Manager: "dpkg"}
			}
			current.Name = strings.TrimPrefix(line, "Package: ")
		} else if strings.HasPrefix(line, "Version: ") {
			current.Version = strings.TrimPrefix(line, "Version: ")
		} else if strings.HasPrefix(line, "Architecture: ") {
			current.Arch = strings.TrimPrefix(line, "Architecture: ")
		} else if strings.HasPrefix(line, "Source: ") {
			current.Source = strings.TrimPrefix(line, "Source: ")
		}
	}
	if current.Name != "" {
		packages = append(packages, current)
	}
	return packages
}

func parseApkInstalled(data []byte) []Package {
	var packages []Package
	var current Package
	current.Manager = "apk"

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			if current.Name != "" {
				packages = append(packages, current)
				current = Package{Manager: "apk"}
			}
			continue
		}
		if strings.HasPrefix(line, "P:") {
			current.Name = strings.TrimPrefix(line, "P:")
		} else if strings.HasPrefix(line, "V:") {
			current.Version = strings.TrimPrefix(line, "V:")
		} else if strings.HasPrefix(line, "A:") {
			current.Arch = strings.TrimPrefix(line, "A:")
		}
	}
	if current.Name != "" {
		packages = append(packages, current)
	}
	return packages
}

func humanizeBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

// ToJSON serializes manifest to JSON for debugging
func (m *ImageManifest) ToJSON() string {
	b, _ := json.MarshalIndent(m, "", "  ")
	return string(b)
}
