package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/apache/pulsar-client-go/pulsar"
)

func send() error {
	c, err := pulsar.NewClient(pulsar.ClientOptions{URL: os.Args[1], TLSTrustCertsFilePath: os.Args[2], TLSValidateHostname: true, OperationTimeout: 8 * time.Second, ConnectionTimeout: 5 * time.Second})
	if err != nil {
		return err
	}
	defer c.Close()
	p, err := c.CreateProducer(pulsar.ProducerOptions{Topic: "go"})
	if err != nil {
		return err
	}
	_, err = p.Send(context.Background(), &pulsar.ProducerMessage{Payload: []byte("x")})
	return err
}

func main() {
	if err := send(); err != nil {
		fmt.Println("FAIL", err)
	} else {
		fmt.Println("sent")
	}
}
