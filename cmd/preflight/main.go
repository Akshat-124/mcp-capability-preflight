package main

import (
	"flag"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Akshat-124/mcp-capability-preflight/internal/auth"
	"github.com/Akshat-124/mcp-capability-preflight/internal/report"
	"github.com/Akshat-124/mcp-capability-preflight/internal/web"
	"golang.org/x/crypto/bcrypt"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "scan" {
		os.Exit(runScan(os.Args[2:], os.Stdout, os.Stderr))
	}
	addr := flag.String("addr", "127.0.0.1:8787", "listen address")
	data := flag.String("data", "data", "directory for the account database")
	schemaPath := flag.String("schema", filepath.Join("schema", "report.schema.json"), "report schema")
	reportPath := flag.String("report", filepath.Join("testdata", "example-report.json"), "report to show")
	secure := flag.Bool("secure-cookie", false, "set the Secure flag on cookies; use behind HTTPS")
	flag.Parse()

	if flag.NArg() > 0 {
		log.Fatal("usage: preflight [-addr 127.0.0.1:8787]")
	}
	doc, err := report.Load(*schemaPath, *reportPath)
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		log.Fatal(err)
	}
	store, err := auth.Open(filepath.Join(*data, "preflight.db"), bcrypt.DefaultCost)
	if err != nil {
		log.Fatal(err)
	}
	defer store.Close()
	site, err := web.New(store, doc, *secure)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("workspace at http://%s", *addr)
	server := &http.Server{
		Addr:              *addr,
		Handler:           site.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	if err := server.ListenAndServe(); err != nil {
		log.Fatal(err)
	}
}
