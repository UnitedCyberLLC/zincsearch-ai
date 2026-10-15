// Command kubesearch-agent ships pod logs from a Kubernetes cluster to KubeSearch AI.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/zincsearch/zincsearch/internal/agent"
)

func main() { os.Exit(run()) }

func run() int {
	var (
		cfg        agent.Config
		kubeconfig string
		tokenFile  string
		namespaces string
		exclude    string
		once       bool
	)
	flag.StringVar(&cfg.Server, "server", os.Getenv("KUBESEARCH_URL"), "KubeSearch base URL (or KUBESEARCH_URL)")
	flag.StringVar(&tokenFile, "token-file", "", "file holding an ingest token (default: KUBESEARCH_INGEST_TOKEN)")
	flag.StringVar(&cfg.Index, "index", "k8s-logs", "log index")
	flag.StringVar(&cfg.Name, "name", "", "agent name (default: hostname)")
	flag.StringVar(&cfg.Cluster, "cluster", os.Getenv("KUBESEARCH_CLUSTER"), "cluster name recorded on every line")
	flag.StringVar(&cfg.Node, "node", os.Getenv("KUBESEARCH_NODE"), "only read pods scheduled on this node (DaemonSet: spec.nodeName)")
	flag.StringVar(&kubeconfig, "kubeconfig", "", "kubeconfig path (default: in-cluster service account, else KUBECONFIG, else ~/.kube/config)")
	flag.StringVar(&namespaces, "namespaces", "", "comma-separated namespaces to read (default: all)")
	flag.StringVar(&exclude, "exclude-namespaces", "", "comma-separated namespaces to skip")
	flag.DurationVar(&cfg.Since, "since", 10*time.Minute, "how far back the first poll reads")
	flag.DurationVar(&cfg.Interval, "interval", 15*time.Second, "time between polls")
	flag.IntVar(&cfg.MaxPodsPerRun, "max-pods", 500, "most pods read per poll")
	flag.BoolVar(&cfg.DryRun, "dry-run", false, "read and redact, but send nothing; print counts")
	flag.BoolVar(&once, "once", false, "poll once and exit")
	flag.Parse()

	cfg.Namespaces, cfg.Exclude = split(namespaces), split(exclude)
	if tokenFile != "" {
		b, err := os.ReadFile(tokenFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, "cannot read the token file")
			return 2
		}
		cfg.Token = strings.TrimSpace(string(b))
	} else {
		cfg.Token = strings.TrimSpace(os.Getenv("KUBESEARCH_INGEST_TOKEN"))
	}
	kube, err := agent.NewKubeAPI(kubeconfig)
	if err != nil {
		fmt.Fprintln(os.Stderr, "kubernetes:", err)
		return 2
	}
	a, err := agent.New(cfg, kube)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	a.Logf = log.Printf
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if once {
		n, err := a.Once(ctx)
		_, errs, red, pods := a.Stats()
		fmt.Printf("pods=%d lines=%d redactions=%d errors=%d\n", pods, n, red, errs)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		return 0
	}
	if err := a.Run(ctx); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func split(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
