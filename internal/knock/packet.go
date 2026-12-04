// Package knock implements wukong's SPA (single packet authorization) protocol.
package knock

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"time"

	"wukong/internal/crypto/sm3"
	"wukong/internal/crypto/sm4"
)

const (
	magic       = "WKSP"
	version     = 1
	maxClientID = 64
	maxAction   = 64
	maxNote     = 512
	macSize     = 32
	nonceSize   = 16
	headerFixed = 4 + 1 + 1 + 1 + 1 + 8 + nonceSize + 2
	keySize     = 32
	tagSize     = 16
)

// Profile selects the cryptographic suite.
type Profile byte

const (
	ProfileStandard Profile = 1 // HMAC-SHA256 + AES-256-GCM
	ProfileSM       Profile = 2 // HMAC-SM3 + SM4-GCM
)

func (p Profile) String() string {
	switch p {
	case ProfileSM:
		return "sm"
	default:
		return "standard"
	}
}

// ParseProfile maps CLI strings to a profile.
func ParseProfile(s string) (Profile, error) {
	switch s {
	case "", "standard", "sha256", "aes":
		return ProfileStandard, nil
	case "sm", "sm3", "sm4":
		return ProfileSM, nil
	default:
		return 0, fmt.Errorf("unknown profile %q", s)
	}
}

// Client is an authorized knock client.
type Client struct {
	ID           string   `json:"id"`
	Key          string   `json:"key"` // base64 standard encoding
	Profile      string   `json:"profile"`
	AllowActions []string `json:"allow_actions"`
	AllowCIDRs   []string `json:"allow_cidrs"`
}

// Packet is the decrypted SPA payload.
type Packet struct {
	Profile   Profile
	ClientID  string
	Timestamp time.Time
	Nonce     [nonceSize]byte
	Action    string
	Note      string
}

// Encode builds an authenticated, encrypted SPA packet.
func Encode(p Packet, key []byte) ([]byte, error) {
	if len(key) != keySize {
		return nil, fmt.Errorf("knock key must be %d bytes", keySize)
	}
	if p.ClientID == "" || len(p.ClientID) > maxClientID {
		return nil, errors.New("invalid client id")
	}
	if p.Action == "" || len(p.Action) > maxAction {
		return nil, errors.New("invalid action")
	}
	if len(p.Note) > maxNote {
		return nil, errors.New("note too long")
	}
	if p.Profile != ProfileStandard && p.Profile != ProfileSM {
		return nil, errors.New("invalid profile")
	}
	if p.Timestamp.IsZero() {
		p.Timestamp = time.Now()
	}
	if p.Nonce == ([nonceSize]byte{}) {
		if _, err := rand.Read(p.Nonce[:]); err != nil {
			return nil, err
		}
	}

	aead, macKey, err := keysFor(p.Profile, key)
	if err != nil {
		return nil, err
	}

	plain := make([]byte, 0, 2+len(p.Action)+len(p.Note))
	plain = append(plain, byte(len(p.Action)))
	plain = append(plain, p.Action...)
	plain = append(plain, 0) // flags
	plain = append(plain, p.Note...)

	ciphertext := aead.Seal(nil, p.Nonce[:12], plain, nil)

	var hdr [headerFixed]byte
	copy(hdr[0:4], magic)
	hdr[4] = version
	hdr[5] = byte(p.Profile)
	hdr[6] = byte(len(p.ClientID))
	hdr[7] = 0
	binary.BigEndian.PutUint64(hdr[8:16], uint64(p.Timestamp.Unix()))
	copy(hdr[16:32], p.Nonce[:])
	binary.BigEndian.PutUint16(hdr[32:34], uint16(len(ciphertext)))

	out := make([]byte, 0, headerFixed+len(p.ClientID)+len(ciphertext)+macSize)
	out = append(out, hdr[:]...)
	out = append(out, p.ClientID...)
	out = append(out, ciphertext...)

	m := hmac.New(hashFor(p.Profile), macKey)
	_, _ = m.Write(out)
	out = m.Sum(out)
	return out, nil
}

// Decode authenticates and decrypts a packet. The caller supplies a client
// lookup because the client ID is plaintext in the header.
func Decode(payload []byte, lookup func(string) (Client, bool)) (Packet, Client, error) {
	var p Packet
	if len(payload) < headerFixed+macSize {
		return p, Client{}, errors.New("packet too short")
	}
	if string(payload[0:4]) != magic {
		return p, Client{}, errors.New("bad magic")
	}
	if payload[4] != version {
		return p, Client{}, errors.New("unsupported version")
	}
	profile := Profile(payload[5])
	if profile != ProfileStandard && profile != ProfileSM {
		return p, Client{}, errors.New("unsupported profile")
	}
	cidLen := int(payload[6])
	if cidLen == 0 || cidLen > maxClientID || len(payload) < headerFixed+cidLen+macSize {
		return p, Client{}, errors.New("bad client id length")
	}
	cipherLen := int(binary.BigEndian.Uint16(payload[32:34]))
	if cipherLen < tagSize || len(payload) != headerFixed+cidLen+cipherLen+macSize {
		return p, Client{}, errors.New("bad ciphertext length")
	}
	clientID := string(payload[headerFixed : headerFixed+cidLen])
	client, ok := lookup(clientID)
	if !ok {
		return p, Client{}, errors.New("unknown client")
	}
	key, err := decodeKey(client.Key)
	if err != nil {
		return p, Client{}, err
	}
	cp, err := ParseProfile(client.Profile)
	if err != nil {
		return p, Client{}, err
	}
	if cp != profile {
		return p, Client{}, errors.New("profile mismatch")
	}
	_, macKey, err := keysFor(profile, key)
	if err != nil {
		return p, Client{}, err
	}
	body := payload[:len(payload)-macSize]
	gotMAC := payload[len(payload)-macSize:]
	m := hmac.New(hashFor(profile), macKey)
	_, _ = m.Write(body)
	if subtle.ConstantTimeCompare(m.Sum(nil), gotMAC) != 1 {
		return p, Client{}, errors.New("bad mac")
	}

	var nonce [nonceSize]byte
	copy(nonce[:], payload[16:32])
	ts := time.Unix(int64(binary.BigEndian.Uint64(payload[8:16])), 0)
	aead, _, err := keysFor(profile, key)
	if err != nil {
		return p, Client{}, err
	}
	ciphertext := payload[headerFixed+cidLen : len(payload)-macSize]
	plain, err := aead.Open(nil, nonce[:12], ciphertext, nil)
	if err != nil {
		return p, Client{}, errors.New("decrypt failed")
	}
	if len(plain) < 2 {
		return p, Client{}, errors.New("bad plaintext")
	}
	actionLen := int(plain[0])
	if actionLen == 0 || len(plain) < 2+actionLen {
		return p, Client{}, errors.New("bad action")
	}
	p = Packet{
		Profile:   profile,
		ClientID:  clientID,
		Timestamp: ts,
		Nonce:     nonce,
		Action:    string(plain[1 : 1+actionLen]),
		Note:      string(plain[2+actionLen:]),
	}
	return p, client, nil
}

func keysFor(profile Profile, key []byte) (cipher.AEAD, []byte, error) {
	encLen := 32
	if profile == ProfileSM {
		encLen = 16 // SM4 uses a 128-bit key
	}
	encKey, err := hkdf.Key(hashFor(profile), key, nil, "wukong-knock-enc", encLen)
	if err != nil {
		return nil, nil, err
	}
	macKey, err := hkdf.Key(hashFor(profile), key, nil, "wukong-knock-mac", keySize)
	if err != nil {
		return nil, nil, err
	}
	var block cipher.Block
	if profile == ProfileSM {
		block, err = sm4.NewCipher(encKey)
	} else {
		block, err = aes.NewCipher(encKey)
	}
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	return aead, macKey, nil
}

func hashFor(profile Profile) func() hash.Hash {
	if profile == ProfileSM {
		return sm3.New
	}
	return sha256.New
}

func decodeKey(s string) ([]byte, error) {
	key, err := base64Decode(s)
	if err != nil {
		return nil, err
	}
	if len(key) != keySize {
		return nil, errors.New("client key must be 32 bytes")
	}
	return key, nil
}
