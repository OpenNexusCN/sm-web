// Mock backend used by P3/P4 integration tests. It intentionally emits
// Java-like headers so the shield can be verified against it.
package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

func main() {
	addr := flag.String("addr", "127.0.0.1:19081", "listen address")
	name := flag.String("name", "app1", "backend name")
	flag.Parse()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/boom", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("<h1>Whitelabel Error Page</h1>org.springframework.web.util.NestedServletException: java.lang.NullPointerException at com.example.App.main(App.java:42)"))
	})
	mux.HandleFunc("/leak", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("java.lang.NullPointerException at com.example.App.main(App.java:42)\n"))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			serveWS(w, r, *name)
			return
		}
		h := w.Header()
		h.Set("Server", "Apache-Coyote/1.1")
		h.Set("X-Powered-By", "Servlet/4.0")
		h.Set("X-Application-Context", "application:prod")
		h.Set("Set-Cookie", "JSESSIONID=mock-session; Path=/; HttpOnly")
		h.Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "backend=%s path=%s real=%s xff=%s proto=%s host=%s port=%s fwd=%s orig=%s mo=%s cookie=%s\n",
			*name, r.URL.Path,
			r.Header.Get("X-Real-IP"), r.Header.Get("X-Forwarded-For"),
			r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-Host"),
			r.Header.Get("X-Forwarded-Port"), r.Header.Get("Forwarded"),
			r.Header.Get("X-Original-URL"), r.Header.Get("X-HTTP-Method-Override"),
			r.Header.Get("Cookie"))
	})

	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("mock backend %s listening on %s", *name, *addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}

func serveWS(w http.ResponseWriter, r *http.Request, name string) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if key == "" {
		http.Error(w, "missing websocket key", http.StatusBadRequest)
		return
	}
	sum := sha1.Sum([]byte(key + wsGUID))
	accept := base64.StdEncoding.EncodeToString(sum[:])

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()

	_, _ = fmt.Fprintf(brw,
		"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\nX-Backend: %s\r\n\r\n",
		accept, name)
	if err := brw.Flush(); err != nil {
		return
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		op, payload, err := readFrame(brw.Reader)
		if err != nil {
			return
		}
		switch op {
		case 0x8: // close
			_ = writeFrame(conn, 0x8, nil)
			return
		case 0x9: // ping
			_ = writeFrame(conn, 0xA, payload)
		case 0x1, 0x2: // text/binary
			_ = writeFrame(conn, op, payload)
		default:
			_ = writeFrame(conn, 0xA, payload)
		}
	}
}

func readFrame(r *bufio.Reader) (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, nil, err
	}
	op := hdr[0] & 0x0f
	masked := hdr[1]&0x80 != 0
	n := int64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		n = int64(binary.BigEndian.Uint64(ext[:]))
	}
	if n < 0 || n > 1<<20 {
		return 0, nil, fmt.Errorf("frame too large: %d", n)
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return op, payload, nil
}

func writeFrame(w io.Writer, op byte, payload []byte) error {
	header := []byte{0x80 | op}
	n := len(payload)
	switch {
	case n < 126:
		header = append(header, byte(n))
	case n <= 0xffff:
		header = append(header, 126, byte(n>>8), byte(n))
	default:
		header = append(header, 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		header = append(header, ext[:]...)
	}
	if _, err := w.Write(header); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}
