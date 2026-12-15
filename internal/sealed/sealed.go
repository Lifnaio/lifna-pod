// Package sealed reads and writes Lifna's encrypted backup archives. The format is libsodium's
// crypto_secretstream_xchacha20poly1305 in 1 MiB chunks, so Core decrypts with PHP's sodium
// functions and a restore can't silently use a truncated or tampered archive.
//
// A sealed archive is: the magic "LIFNA-BK2\0", the 8-byte little-endian key id, the 24-byte
// secretstream header, then the chunks. Core derives each archive's key from its own master key
// and the key id, so a Pod only ever holds the key for the one backup it is working on.
package sealed

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/poly1305" //nolint:staticcheck // secretstream needs the raw one-time MAC
)

// Magic starts every archive this package writes.
const Magic = "LIFNA-BK2\x00"

const (
	KeySize    = 32
	headerSize = 24
	// ChunkSize must match Core's reader, which pulls 1 MiB plus the overhead per chunk.
	ChunkSize = 1024 * 1024
	overhead  = 1 + poly1305.TagSize

	tagMessage = 0x00
	tagRekey   = 0x02
	tagFinal   = 0x03
)

var ErrCorrupt = errors.New("encrypted backup failed authentication")

type state struct {
	key   [32]byte
	nonce [12]byte // 4-byte counter, then the 8-byte inonce
}

func newState(key, header []byte) (*state, error) {
	k, err := chacha20.HChaCha20(key, header[:16])
	if err != nil {
		return nil, err
	}
	s := &state{}
	copy(s.key[:], k)
	s.resetCounter()
	copy(s.nonce[4:], header[16:24])
	return s, nil
}

func (s *state) resetCounter() {
	for i := 0; i < 4; i++ {
		s.nonce[i] = 0
	}
	s.nonce[0] = 1
}

func (s *state) stream(counter uint32) *chacha20.Cipher {
	c, err := chacha20.NewUnauthenticatedCipher(s.key[:], s.nonce[:])
	if err != nil {
		panic(err) // key and nonce sizes are fixed
	}
	c.SetCounter(counter)
	return c
}

// seal encrypts one chunk exactly as crypto_secretstream_xchacha20poly1305_push does with no
// additional data, including libsodium's padding of (16 - 64 + mlen) & 15 bytes.
func (s *state) seal(msg []byte, tag byte) []byte {
	var polyKey [32]byte
	s.stream(0).XORKeyStream(polyKey[:], polyKey[:])
	mac := poly1305.New(&polyKey)

	var block [64]byte
	block[0] = tag
	s.stream(1).XORKeyStream(block[:], block[:])
	_, _ = mac.Write(block[:])

	out := make([]byte, 1+len(msg), 1+len(msg)+poly1305.TagSize)
	out[0] = block[0]
	s.stream(2).XORKeyStream(out[1:], msg)
	_, _ = mac.Write(out[1:])
	s.finishMAC(mac, len(msg))
	sum := mac.Sum(nil)
	s.advance(sum, tag)
	return append(out, sum...)
}

// open decrypts one chunk and returns its plaintext and tag.
func (s *state) open(in []byte) ([]byte, byte, error) {
	if len(in) < overhead {
		return nil, 0, ErrCorrupt
	}
	mlen := len(in) - overhead
	var polyKey [32]byte
	s.stream(0).XORKeyStream(polyKey[:], polyKey[:])
	mac := poly1305.New(&polyKey)

	var block [64]byte
	block[0] = in[0]
	s.stream(1).XORKeyStream(block[:], block[:])
	tag := block[0]
	block[0] = in[0]
	_, _ = mac.Write(block[:])

	c := in[1 : 1+mlen]
	_, _ = mac.Write(c)
	s.finishMAC(mac, mlen)
	sum := mac.Sum(nil)
	if subtle.ConstantTimeCompare(sum, in[1+mlen:]) != 1 {
		return nil, 0, ErrCorrupt
	}
	msg := make([]byte, mlen)
	s.stream(2).XORKeyStream(msg, c)
	s.advance(sum, tag)
	return msg, tag, nil
}

func (s *state) finishMAC(mac *poly1305.MAC, mlen int) {
	var pad [16]byte
	_, _ = mac.Write(pad[:(16-64+mlen)&15])
	var lens [16]byte
	binary.LittleEndian.PutUint64(lens[:8], 0)
	binary.LittleEndian.PutUint64(lens[8:], uint64(64+mlen))
	_, _ = mac.Write(lens[:])
}

func (s *state) advance(sum []byte, tag byte) {
	for i := 0; i < 8; i++ {
		s.nonce[4+i] ^= sum[i]
	}
	counter := binary.LittleEndian.Uint32(s.nonce[:4]) + 1
	binary.LittleEndian.PutUint32(s.nonce[:4], counter)
	if tag&tagRekey != 0 || counter == 0 {
		s.rekey()
	}
}

func (s *state) rekey() {
	var buf [40]byte
	copy(buf[:32], s.key[:])
	copy(buf[32:], s.nonce[4:])
	s.stream(0).XORKeyStream(buf[:], buf[:])
	copy(s.key[:], buf[:32])
	copy(s.nonce[4:], buf[32:])
	s.resetCounter()
}

// Encrypt reads src to the end and writes it to dst as a sealed archive.
func Encrypt(dst io.Writer, src io.Reader, key []byte, keyID uint64) error {
	if len(key) != KeySize {
		return fmt.Errorf("backup key must be %d bytes", KeySize)
	}
	header := make([]byte, headerSize)
	if _, err := rand.Read(header); err != nil {
		return err
	}
	st, err := newState(key, header)
	if err != nil {
		return err
	}
	var id [8]byte
	binary.LittleEndian.PutUint64(id[:], keyID)
	if _, err := dst.Write(append(append([]byte(Magic), id[:]...), header...)); err != nil {
		return err
	}

	cur := make([]byte, ChunkSize)
	n, err := io.ReadFull(src, cur)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return err
	}
	cur = cur[:n]
	for {
		next := make([]byte, ChunkSize)
		m, err := io.ReadFull(src, next)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
		tag := byte(tagMessage)
		if m == 0 {
			tag = tagFinal
		}
		if _, err := dst.Write(st.seal(cur, tag)); err != nil {
			return err
		}
		if tag == tagFinal {
			return nil
		}
		cur = next[:m]
	}
}

// Decrypt reads a sealed archive from src and writes the plaintext to dst. It fails unless the
// archive is complete, untampered and was sealed for keyID.
func Decrypt(dst io.Writer, src io.Reader, key []byte, keyID uint64) error {
	if len(key) != KeySize {
		return fmt.Errorf("backup key must be %d bytes", KeySize)
	}
	head := make([]byte, len(Magic)+8+headerSize)
	if _, err := io.ReadFull(src, head); err != nil {
		return errors.New("encrypted backup is too short")
	}
	if !bytes.Equal(head[:len(Magic)], []byte(Magic)) {
		return errors.New("encrypted backup format is not recognised")
	}
	if binary.LittleEndian.Uint64(head[len(Magic):len(Magic)+8]) != keyID {
		return errors.New("encrypted backup belongs to another backup")
	}
	st, err := newState(key, head[len(Magic)+8:])
	if err != nil {
		return err
	}
	buf := make([]byte, ChunkSize+overhead)
	for {
		n, err := io.ReadFull(src, buf)
		if err == io.EOF {
			return errors.New("encrypted backup is incomplete")
		}
		if err != nil && err != io.ErrUnexpectedEOF {
			return err
		}
		msg, tag, err := st.open(buf[:n])
		if err != nil {
			return err
		}
		if _, err := dst.Write(msg); err != nil {
			return err
		}
		if tag == tagFinal {
			if extra, _ := src.Read(make([]byte, 1)); extra > 0 {
				return errors.New("encrypted backup has trailing data")
			}
			return nil
		}
		if n < len(buf) {
			return errors.New("encrypted backup is incomplete")
		}
	}
}
