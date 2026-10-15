package agent

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	saDir = "/var/run/secrets/kubernetes.io/serviceaccount"
)

// KubeAPI is a minimal Kubernetes API client: it can list pods and read their logs, nothing else.
type KubeAPI struct {
	Server string
	Token  func() (string, error)
	HTTP   *http.Client
}

type kubeconfig struct {
	CurrentContext string `yaml:"current-context"`
	Clusters       []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server   string `yaml:"server"`
			CAData   string `yaml:"certificate-authority-data"`
			CAFile   string `yaml:"certificate-authority"`
			Insecure bool   `yaml:"insecure-skip-tls-verify"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Users []struct {
		Name string `yaml:"name"`
		User struct {
			Token     string `yaml:"token"`
			TokenFile string `yaml:"tokenFile"`
			CertData  string `yaml:"client-certificate-data"`
			KeyData   string `yaml:"client-key-data"`
			CertFile  string `yaml:"client-certificate"`
			KeyFile   string `yaml:"client-key"`
			Exec      any    `yaml:"exec"`
		} `yaml:"user"`
	} `yaml:"users"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
}

// NewKubeAPI uses the pod's service account when running in a cluster, otherwise the kubeconfig at path
// (KUBECONFIG or ~/.kube/config when empty). Credentials are read here and never logged.
func NewKubeAPI(path string) (*KubeAPI, error) {
	if path == "" && os.Getenv("KUBECONFIG") == "" && os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return inCluster()
	}
	if path == "" {
		path = os.Getenv("KUBECONFIG")
	}
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		path = filepath.Join(home, ".kube", "config")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cannot read kubeconfig: %w", err)
	}
	return fromKubeconfig(raw, filepath.Dir(path))
}

func inCluster() (*KubeAPI, error) {
	ca, err := os.ReadFile(filepath.Join(saDir, "ca.crt"))
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(ca)
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("not running in a cluster")
	}
	return &KubeAPI{
		Server: "https://" + hostPort(host, port),
		Token: func() (string, error) { // the projected token rotates, so it is read on every request
			b, err := os.ReadFile(filepath.Join(saDir, "token"))
			return string(b), err
		},
		HTTP: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}},
	}, nil
}

func fromKubeconfig(raw []byte, dir string) (*KubeAPI, error) {
	var kc kubeconfig
	if err := yaml.Unmarshal(raw, &kc); err != nil {
		return nil, fmt.Errorf("kubeconfig is not valid YAML: %w", err)
	}
	var clusterName, userName string
	for _, c := range kc.Contexts {
		if c.Name == kc.CurrentContext {
			clusterName, userName = c.Context.Cluster, c.Context.User
		}
	}
	if clusterName == "" {
		return nil, errors.New("kubeconfig has no current context")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	api := &KubeAPI{}
	found := false
	for _, c := range kc.Clusters {
		if c.Name != clusterName {
			continue
		}
		found = true
		api.Server = c.Cluster.Server
		tlsCfg.InsecureSkipVerify = c.Cluster.Insecure //nolint:gosec // the operator's own kubeconfig asked for it
		ca, err := readData(c.Cluster.CAData, c.Cluster.CAFile, dir)
		if err != nil {
			return nil, err
		}
		if len(ca) > 0 {
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(ca)
			tlsCfg.RootCAs = pool
		}
	}
	if !found || api.Server == "" {
		return nil, errors.New("kubeconfig cluster has no server")
	}
	for _, u := range kc.Users {
		if u.Name != userName {
			continue
		}
		if u.User.Exec != nil {
			return nil, errors.New("kubeconfig uses an exec credential plugin, which the agent does not run; use a token or client certificate")
		}
		tok, tokFile := u.User.Token, u.User.TokenFile
		api.Token = func() (string, error) {
			if tokFile != "" {
				b, err := os.ReadFile(resolve(tokFile, dir))
				return string(b), err
			}
			return tok, nil
		}
		cert, err := readData(u.User.CertData, u.User.CertFile, dir)
		if err != nil {
			return nil, err
		}
		key, err := readData(u.User.KeyData, u.User.KeyFile, dir)
		if err != nil {
			return nil, err
		}
		if len(cert) > 0 && len(key) > 0 {
			pair, err := tls.X509KeyPair(cert, key)
			if err != nil {
				return nil, fmt.Errorf("bad client certificate: %w", err)
			}
			tlsCfg.Certificates = []tls.Certificate{pair}
		}
	}
	if api.Token == nil {
		api.Token = func() (string, error) { return "", nil }
	}
	api.HTTP = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	return api, nil
}

func resolve(p, dir string) string {
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(dir, p)
}

func readData(b64, file, dir string) ([]byte, error) {
	if b64 != "" {
		return base64.StdEncoding.DecodeString(b64)
	}
	if file != "" {
		return os.ReadFile(resolve(file, dir))
	}
	return nil, nil
}

func hostPort(host, port string) string {
	for _, c := range host {
		if c == ':' {
			return "[" + host + "]:" + port
		}
	}
	return host + ":" + port
}
