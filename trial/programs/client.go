// One connection with the defaults of Go. Arguments: port, and "1.2" for TLS 1.2 at most.
package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"os"
	"runtime"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println(runtime.Version())
		return
	}
	config := &tls.Config{InsecureSkipVerify: true} // the certificate of the trial, the key exchange stays as it is
	if len(os.Args) > 2 {
		config.MaxVersion = tls.VersionTLS12
	}
	conn, err := tls.Dial("tcp", "localhost:"+os.Args[1], config)
	if err != nil {
		fmt.Println("no connection:", err)
		os.Exit(1)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "GET / HTTP/1.0\r\n\r\n")
	n, _ := io.Copy(io.Discard, conn)
	fmt.Println("bytes received:", n)
}
