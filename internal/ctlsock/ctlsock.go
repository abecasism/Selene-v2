// Package ctlsock es el cliente del socket de control de selened.
package ctlsock

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"time"
)

// Poke pide a selened que resincronice el firewall con la base de datos.
func Poke(path string) error {
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second))
	fmt.Fprintln(c, "sync")
	resp, _ := bufio.NewReader(c).ReadString('\n')
	if strings.TrimSpace(resp) != "ok" {
		return fmt.Errorf("selened respondió: %s", strings.TrimSpace(resp))
	}
	return nil
}
