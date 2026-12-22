// Go's crypto/tls as a client. Prints the same fields as probe.py.
package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

func main() {
	addr := flag.String("addr", "nginx:8443", "host:port to connect to")
	sni := flag.String("sni", "", "server name (default: the host in -addr)")
	caFile := flag.String("ca", "", "PEM file with the roots to trust")
	id := flag.String("id", "", "request id for the nginx access log")
	flag.Parse()

	host, _, err := net.SplitHostPort(*addr)
	if err != nil {
		fail(err.Error())
	}
	if *sni == "" {
		*sni = host
	}

	// Add each root separately and count the roots Go can't parse.
	pool := x509.NewCertPool()
	data, err := os.ReadFile(*caFile)
	if err != nil {
		fail(err.Error())
	}
	skipped := 0
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			skipped++
			continue
		}
		pool.AddCert(cert)
	}

	var version, group, leaf, errText string
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", *addr, &tls.Config{ServerName: *sni, RootCAs: pool})
	if err != nil {
		errText = err.Error()
	} else {
		state := conn.ConnectionState()
		version = tls.VersionName(state.Version)
		group = state.CurveID.String()
		if len(state.PeerCertificates) > 0 {
			leaf = base64.StdEncoding.EncodeToString(state.PeerCertificates[0].Raw)
		}
		fmt.Fprintf(conn, "GET /?id=%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", *id, *sni)
		status, _ := bufio.NewReader(conn).ReadString('\n')
		if !strings.HasPrefix(status, "HTTP/1.1 200") {
			errText = "unexpected response: " + strings.TrimSpace(status)
		}
		conn.Close()
	}
	notes := ""
	if skipped > 0 {
		notes = fmt.Sprintf("%d root(s) unreadable by Go", skipped)
	}
	fmt.Println(strings.Join([]string{version, group, leaf, errText, notes}, "\t"))
}

func fail(msg string) {
	fmt.Println(strings.Join([]string{"", "", "", msg, ""}, "\t"))
	os.Exit(0)
}
