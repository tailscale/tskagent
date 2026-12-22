// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package tskagent_test

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http/httptest"
	"testing"

	"github.com/creachadair/taskgroup"
	"github.com/google/go-cmp/cmp"
	"github.com/tailscale/setec/client/setec"
	"github.com/tailscale/setec/setectest"
	"github.com/tailscale/tskagent"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	_ "embed"
)

//go:embed testdata/test.key
var testPrivKey string

//go:embed testdata/test.key.pub
var testPubKey []byte

func TestAgent(t *testing.T) {
	const testSecret = "test/ssh-agent/key"

	// Set up a fake setec server containing the test private key.
	db := setectest.NewDB(t, nil)
	db.MustPut(db.Superuser, testSecret, testPrivKey)
	ss := setectest.NewServer(t, db, nil)
	hs := httptest.NewServer(ss.Mux)
	defer hs.Close()

	// Set up an agent communicating with the fake setec.
	ts := tskagent.NewServer(tskagent.Config{
		Client: setec.Client{Server: hs.URL, DoHTTP: hs.Client().Do},
		Prefix: "test/ssh-agent",
		Logf:   t.Logf,
	})
	if err := ts.Update(context.Background()); err != nil {
		t.Fatalf("Initial update failed: %v", err)
	}

	// Parse the public key to offer.
	pubKey, _, _, rest, err := ssh.ParseAuthorizedKey(testPubKey)
	if err != nil {
		t.Fatalf("Parse authorized key: %v", err)
	} else if len(rest) != 0 {
		t.Error("Extra data after authorized key")
	}

	// Run the agent over a pipe and make sure client calls do what they should.
	cconn, sconn := net.Pipe()
	cli := taskgroup.Run(func() { ts.ServeOne(sconn) })
	defer func() { cconn.Close(); cli.Wait() }()
	mustUpdate := func(t *testing.T) {
		t.Helper()
		if err := ts.Update(context.Background()); err != nil {
			t.Fatalf("Update failed: %v", err)
		}
	}

	ac := agent.NewClient(cconn)
	altKey := ed25519.NewKeyFromSeed([]byte("00000000000000000000000000000000")) // throwaway

	t.Run("AddDoesNotWork", func(t *testing.T) {
		err := ac.Add(agent.AddedKey{
			PrivateKey: altKey,
			Comment:    "Nothing to see here",
		})
		if err == nil {
			t.Errorf("Add key %v: did not get expected error", altKey)
		}
	})

	t.Run("Locking", func(t *testing.T) {
		const pp = "foo"
		if err := ac.Lock([]byte(pp)); err != nil {
			t.Fatalf("Lock: unexpected error: %v", err)
		}
		if err := ac.Lock([]byte(pp)); err == nil {
			t.Error("Re-lock: did not get expected error")
		}
		if err := ac.Unlock([]byte("wrong")); err == nil {
			t.Error("Unlock wrong: did not get expected error")
		}
		if err := ac.Unlock([]byte(pp)); err != nil {
			t.Fatalf("Unlock: unexpected error: %v", err)
		}
		if err := ac.Unlock([]byte(pp)); err == nil {
			t.Error("Re-unlock: did not get expected error")
		}
	})

	t.Run("List", func(t *testing.T) {
		lst, err := ac.List()
		if err != nil {
			t.Fatalf("List: unexpected error: %v", err)
		}
		if diff := cmp.Diff(lst, []*agent.Key{{
			Format:  "ssh-ed25519",
			Blob:    pubKey.Marshal(),
			Comment: "Dummy key for testing",
		}}); diff != "" {
			t.Errorf("Wrong keys (-got, +want):\n%s", diff)
		}
	})

	t.Run("Signers", func(t *testing.T) {
		lst, err := ac.Signers()
		if err != nil {
			t.Fatalf("Signers: unexpected error: %v", err)
		}
		if len(lst) != 1 {
			t.Fatalf("Got %d signers, want 1", len(lst))
		}
		if diff := cmp.Diff(lst[0].PublicKey().Marshal(), pubKey.Marshal()); diff != "" {
			t.Errorf("Wrong signer (-got, +want):\n%s", diff)
		}
	})

	t.Run("Sign", func(t *testing.T) {
		const testInput = "boo likes forests"
		sig, err := ac.Sign(pubKey, []byte(testInput))
		if err != nil {
			t.Fatalf("Sign: unexpected error: %v", err)
		}
		if got, want := sig.Format, "ssh-ed25519"; got != want {
			t.Errorf("Sign format: got %q, want %q", got, want)
		}
		if len(sig.Rest) != 0 {
			t.Errorf("Sign: extra data after signature: %q", sig.Rest)
		}
	})

	t.Run("RemoveAll", func(t *testing.T) {
		defer mustUpdate(t)
		if err := ac.RemoveAll(); err != nil {
			t.Errorf("RemoveAll: unexpected error: %v", err)
		}
		lst, err := ac.List()
		if err != nil {
			t.Errorf("List: unexpected error: %v", err)
		} else if len(lst) != 0 {
			t.Errorf("List: got %+v, want empty", lst)
		}
	})

	t.Run("RemoveMissing", func(t *testing.T) {
		key, err := ssh.NewSignerFromKey(altKey)
		if err != nil {
			t.Fatalf("Convert key: %v", err)
		}
		if err := ac.Remove(key.PublicKey()); err == nil {
			t.Error("Remove missing unexpectedly succeeded")
		}
	})

	t.Run("RemovePresent", func(t *testing.T) {
		defer mustUpdate(t)
		if err := ac.Remove(pubKey); err != nil {
			t.Errorf("Remove: unexpected error: %v", err)
		}
		if err := ac.Remove(pubKey); err == nil {
			t.Error("Remove again: unexpectedly succeeded")
		}
		mustUpdate(t)
	})
}

func TestLockedAgent(t *testing.T) {
	const testSecret = "test/ssh-agent/key"

	db := setectest.NewDB(t, nil)
	db.MustPut(db.Superuser, testSecret, testPrivKey)
	ss := setectest.NewServer(t, db, nil)
	hs := httptest.NewServer(ss.Mux)
	defer hs.Close()

	ts := tskagent.NewServer(tskagent.Config{
		Client: setec.Client{Server: hs.URL, DoHTTP: hs.Client().Do},
		Prefix: "test/ssh-agent",
		Logf:   t.Logf,
	})
	if err := ts.Update(t.Context()); err != nil {
		t.Fatalf("Initial update failed: %v", err)
	}

	pubKey, _, _, rest, err := ssh.ParseAuthorizedKey(testPubKey)
	if err != nil {
		t.Fatalf("Parse authorized key: %v", err)
	} else if len(rest) != 0 {
		t.Error("Extra data after authorized key")
	}

	cconn, sconn := net.Pipe()
	cli := taskgroup.Run(func() { ts.ServeOne(sconn) })
	defer func() { cconn.Close(); cli.Wait() }()
	ac := agent.NewClient(cconn)

	const pp = "foo"
	if err := ts.Lock([]byte(pp)); err != nil {
		t.Fatalf("Lock: unexpected error: %v", err)
	}

	// While locked, signing and key mutation must fail.
	// The wire client reports all failures as generic errors, so only the
	// presence of an error is checked here.
	const testInput = "boo likes forests"
	data := []byte(testInput)
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"sign", func() error { _, err := ac.Sign(pubKey, data); return err }},
		{"sign_with_flags", func() error {
			_, err := ac.SignWithFlags(pubKey, data, agent.SignatureFlagRsaSha256)
			return err
		}},
		{"remove", func() error { return ac.Remove(pubKey) }},
		{"remove_all", func() error { return ac.RemoveAll() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); err == nil {
				t.Error("locked agent: did not get expected error")
			}
		})
	}
	if _, err := ts.Signers(); !errors.Is(err, tskagent.ErrLocked) {
		t.Errorf("Signers while locked: got %v, want %v", err, tskagent.ErrLocked)
	}
	if keys, err := ac.List(); err != nil {
		t.Errorf("List while locked: unexpected error: %v", err)
	} else if len(keys) != 0 {
		t.Errorf("List while locked: got %d keys, want 0", len(keys))
	}
	if err := ts.Update(t.Context()); !errors.Is(err, tskagent.ErrLocked) {
		t.Errorf("Update while locked: got %v, want %v", err, tskagent.ErrLocked)
	}

	// Keys must still be usable once the agent is unlocked.
	if err := ts.Unlock([]byte(pp)); err != nil {
		t.Fatalf("Unlock: unexpected error: %v", err)
	}
	if err := ts.Update(t.Context()); err != nil {
		t.Errorf("Update after unlock: unexpected error: %v", err)
	}
	if _, err := ac.Sign(pubKey, data); err != nil {
		t.Errorf("Sign after unlock: unexpected error: %v", err)
	}
	if sigs, err := ac.Signers(); err != nil {
		t.Errorf("Signers after unlock: unexpected error: %v", err)
	} else if len(sigs) != 1 {
		t.Errorf("Signers after unlock: got %d, want 1", len(sigs))
	}
}

//go:embed testdata/rsa_test.key
var rsaTestPrivKey string

//go:embed testdata/rsa_test.key.pub
var rsaTestPubKey []byte

func TestSignWithFlags(t *testing.T) {
	const testSecret = "test/ssh-agent/rsa-key"

	// Set up a fake setec server containing an RSA test private key.
	db := setectest.NewDB(t, nil)
	db.MustPut(db.Superuser, testSecret, rsaTestPrivKey)
	ss := setectest.NewServer(t, db, nil)
	hs := httptest.NewServer(ss.Mux)
	defer hs.Close()

	ts := tskagent.NewServer(tskagent.Config{
		Client: setec.Client{Server: hs.URL, DoHTTP: hs.Client().Do},
		Prefix: "test/ssh-agent",
		Logf:   t.Logf,
	})
	if err := ts.Update(context.Background()); err != nil {
		t.Fatalf("Initial update failed: %v", err)
	}

	pubKey, _, _, rest, err := ssh.ParseAuthorizedKey(rsaTestPubKey)
	if err != nil {
		t.Fatalf("Parse authorized key: %v", err)
	} else if len(rest) != 0 {
		t.Error("Extra data after authorized key")
	}

	cconn, sconn := net.Pipe()
	cli := taskgroup.Run(func() { ts.ServeOne(sconn) })
	defer func() { cconn.Close(); cli.Wait() }()
	ac := agent.NewClient(cconn)

	const testInput = "wow much secure"
	data := []byte(testInput)

	for _, tc := range []struct {
		name       string
		flags      agent.SignatureFlags
		wantFormat string
	}{
		{"RSA_SHA256", agent.SignatureFlagRsaSha256, ssh.KeyAlgoRSASHA256},
		{"RSA_SHA512", agent.SignatureFlagRsaSha512, ssh.KeyAlgoRSASHA512},
		{"NoFlags", 0, ssh.KeyAlgoRSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sig, err := ac.SignWithFlags(pubKey, data, tc.flags)
			if err != nil {
				t.Fatalf("SignWithFlags(%d): unexpected error: %v", tc.flags, err)
			}
			if sig.Format != tc.wantFormat {
				t.Errorf("SignWithFlags(%d): got format %q, want %q", tc.flags, sig.Format, tc.wantFormat)
			}
			if err := pubKey.Verify(data, sig); err != nil {
				t.Errorf("Verify %s signature: %v", sig.Format, err)
			}
		})
	}

	t.Run("UnsupportedFlags", func(t *testing.T) {
		if _, err := ac.SignWithFlags(pubKey, data, agent.SignatureFlags(1<<20)); err == nil {
			t.Error("SignWithFlags(bogus): did not get expected error")
		}
	})

	t.Run("MissingKey", func(t *testing.T) {
		altSigner, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed([]byte("00000000000000000000000000000000")))
		if err != nil {
			t.Fatalf("Convert key: %v", err)
		}
		if _, err := ac.SignWithFlags(altSigner.PublicKey(), data, agent.SignatureFlagRsaSha256); err == nil {
			t.Error("SignWithFlags(missing key): did not get expected error")
		}
	})

	t.Run("Extension", func(t *testing.T) {
		if _, err := ac.Extension("query", nil); !errors.Is(err, agent.ErrExtensionUnsupported) {
			t.Errorf("Extension(query): got %v, want ErrExtensionUnsupported", err)
		}
	})
}
