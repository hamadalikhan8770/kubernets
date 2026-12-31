// Command collector is the KubeService Report per-cluster collector
// groundwork (KUB-7). It performs NO cluster access yet: the real
// read-only collector (least-privilege RBAC, no Secret contents)
// lands in the collector issue. This binary only proves the build
// and packaging path.
package main

import (
	"fmt"
	"os"
)

func main() {
	mode := os.Getenv("COLLECTOR_MODE")
	if mode == "" {
		mode = "groundwork"
	}
	fmt.Printf("kubeservice-collector mode=%s (no cluster access in groundwork stage; read-only by design)\n", mode)
}
