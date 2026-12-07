package connectorhost

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestLocalInstallInspectionPersistenceFailStops(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("isolated shell filesystem fault injection")
	}
	for _, test := range []struct{ stage, id string }{
		{"intent", inventoryID}, {"failure", inventoryID},
		{"intent", ""}, {"failure", ""},
	} {
		t.Run(test.stage+"/"+test.id, func(t *testing.T) {
			stage := test.stage
			root := t.TempDir()
			store, err := OpenStore(filepath.Join(root, "state"))
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			host := newTestHost(store, nil)
			server, err := NewLocalControlServer(host, 0)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan error, 1)
			go func() { done <- server.Serve(ctx) }()
			defer func() {
				cancel()
				if err := <-done; err != nil {
					t.Error(err)
				}
			}()
			client, err := NewLocalControlClient(store.Root())
			if err != nil {
				t.Fatal(err)
			}
			state := filepath.Join(store.Root(), "host.json")
			block := fmt.Sprintf("mv %q %q\nmkdir %q\n", state, state+".retained", state)
			source := filepath.Join(root, "candidate.sh")
			body := "#!/bin/sh\nexit 1\n"
			if stage == "failure" {
				body = "#!/bin/sh\nset -e\n" + block + "exit 1\n"
			} else {
				if err := os.Rename(state, state+".retained"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(state, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(source, []byte(body), 0o700); err != nil {
				t.Fatal(err)
			}
			_, err = client.Install(t.Context(), LocalInstallRequest{InstallationID: test.id, SourcePath: source})
			if err == nil || !strings.Contains(err.Error(), ErrActivationPersistence.Error()) {
				t.Fatalf("authenticated explicit-ID persistence fault = %v", err)
			}
			select {
			case fatal := <-host.outputFailure:
				if !errors.Is(fatal, ErrActivationPersistence) {
					t.Fatal(fatal)
				}
			default:
				t.Fatal("explicit-ID install did not request daemon fail-stop")
			}
			if len(store.Connectors()) != 0 {
				t.Fatal("inspection persistence failure fabricated an installation")
			}
			if stage == "failure" && len(store.state.Inspections) != 1 {
				t.Fatal("inspection failure lost its durable intent")
			}
		})
	}
}

func TestLocalControlAuthenticatesAndCleansMatchingDescriptor(t *testing.T) {
	root := filepath.Join(t.TempDir(), "instance")
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	host := newTestHost(store, nil)
	server, err := NewLocalControlServer(host, 0)
	if err != nil {
		t.Fatal(err)
	}
	descriptor, err := ReadControlDescriptor(root)
	if err != nil {
		t.Fatal(err)
	}
	token, err := base64.RawURLEncoding.DecodeString(descriptor.Token)
	if err != nil || len(token) != 32 || descriptor.Port == 0 || descriptor.PID != os.Getpid() {
		t.Fatalf("descriptor = %+v, token bytes = %d, error = %v", descriptor, len(token), err)
	}
	info, err := os.Stat(filepath.Join(root, controlDescriptor))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("descriptor mode = %o", info.Mode().Perm())
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- server.Serve(ctx) }()
	request, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+portString(descriptor.Port)+"/v1/access", nil)
	if err != nil {
		t.Fatal(err)
	}
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", response.StatusCode)
	}
	client, err := NewLocalControlClient(root)
	if err != nil {
		t.Fatal(err)
	}
	if transport := client.http.Transport.(*http.Transport); transport.Proxy != nil {
		t.Fatal("local control client has a proxy function")
	}
	if err := client.SetAccess(t.Context(), AccessNone); err != nil {
		t.Fatal(err)
	}
	if mode, err := client.Access(t.Context()); err != nil || mode != AccessNone {
		t.Fatalf("access = %q, %v", mode, err)
	}
	cancel()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, controlDescriptor)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("descriptor remains after shutdown: %v", err)
	}
}

func TestLocalControlPreservesDescriptorWithDifferentNonce(t *testing.T) {
	root := filepath.Join(t.TempDir(), "instance")
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server, err := NewLocalControlServer(newTestHost(store, nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	replacement := server.descriptor
	replacement.Nonce, err = randomControlSecret(24)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(replacement)
	if err != nil {
		t.Fatal(err)
	}
	if err := atomicWrite(filepath.Join(root, controlDescriptor), body, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- server.Serve(ctx) }()
	cancel()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
	current, err := ReadControlDescriptor(root)
	if err != nil || current.Nonce != replacement.Nonce {
		t.Fatalf("replacement descriptor = %+v, %v", current, err)
	}
}

func TestControlDescriptorReadableDuringPublication(t *testing.T) {
	token, err := randomControlSecret(32)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := randomControlSecret(24)
	if err != nil {
		t.Fatal(err)
	}
	want := ControlDescriptor{Protocol: controlProtocol, Port: 12345, Token: token, PID: os.Getpid(), Nonce: nonce}
	body, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			root := t.TempDir()
			done := make(chan struct{})
			var writeErr error
			go func() {
				defer close(done)
				writeErr = atomicWrite(filepath.Join(root, controlDescriptor), body, 0o600)
			}()
			defer func() {
				<-done
				if writeErr != nil {
					t.Errorf("publish descriptor: %v", writeErr)
				}
			}()
			for {
				finished := false
				select {
				case <-done:
					finished = true
				default:
				}
				got, err := ReadControlDescriptor(root)
				if !finished && errors.Is(err, os.ErrNotExist) {
					runtime.Gosched()
					continue
				}
				if err != nil {
					t.Fatalf("read published descriptor: %v", err)
				}
				if got != want {
					t.Fatalf("descriptor = %+v, want %+v", got, want)
				}
				if finished {
					break
				}
			}
		})
	}
}

func TestLocalControlRejectsUnknownJSONFields(t *testing.T) {
	root := filepath.Join(t.TempDir(), "instance")
	store, err := OpenStore(root)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	server, err := NewLocalControlServer(newTestHost(store, nil), 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() { result <- server.Serve(ctx) }()
	request, err := http.NewRequest(http.MethodPost, "http://127.0.0.1:"+portString(server.descriptor.Port)+"/v1/access", bytes.NewBufferString(`{"mode":"full","extra":true}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+server.descriptor.Token)
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusBadRequest {
		t.Fatalf("unknown-field status = %d", response.StatusCode)
	}
	cancel()
	if err := <-result; err != nil {
		t.Fatal(err)
	}
}

func portString(port int) string {
	return fmt.Sprint(port)
}
