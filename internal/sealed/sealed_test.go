package sealed

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func key(t *testing.T) []byte {
	k := make([]byte, KeySize)
	if _, err := rand.Read(k); err != nil {
		t.Fatal(err)
	}
	return k
}

func TestRoundTripAcrossChunkBoundaries(t *testing.T) {
	k := key(t)
	for _, size := range []int{0, 1, 47, 48, ChunkSize - 1, ChunkSize, ChunkSize + 1, 2*ChunkSize + 5} {
		plain := make([]byte, size)
		_, _ = rand.Read(plain)
		var sealed bytes.Buffer
		if err := Encrypt(&sealed, bytes.NewReader(plain), k, 42); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := Decrypt(&out, bytes.NewReader(sealed.Bytes()), k, 42); err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if !bytes.Equal(out.Bytes(), plain) {
			t.Fatalf("size %d: plaintext differs", size)
		}
	}
}

func TestRefusesTamperingTruncationAndTheWrongBackup(t *testing.T) {
	k := key(t)
	plain := bytes.Repeat([]byte("drupal"), ChunkSize/3)
	var sealed bytes.Buffer
	if err := Encrypt(&sealed, bytes.NewReader(plain), k, 7); err != nil {
		t.Fatal(err)
	}
	raw := sealed.Bytes()

	flipped := append([]byte(nil), raw...)
	flipped[len(flipped)/2] ^= 1
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(flipped), k, 7); err == nil {
		t.Fatal("tampered archive decrypted")
	}
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(raw[:ChunkSize+overhead+42]), k, 7); err == nil {
		t.Fatal("truncated archive decrypted")
	}
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(raw), k, 8); err == nil {
		t.Fatal("archive opened for another backup id")
	}
	if err := Decrypt(&bytes.Buffer{}, bytes.NewReader(raw), key(t), 7); err == nil {
		t.Fatal("archive opened with another key")
	}
}

// Core decrypts with PHP's sodium extension; when PHP is around, prove both directions agree.
func TestInteroperatesWithPHPSodium(t *testing.T) {
	php, err := exec.LookPath("php")
	if err != nil {
		t.Skip("php not installed")
	}
	k := key(t)
	plain := make([]byte, ChunkSize+12345)
	_, _ = rand.Read(plain)
	dir := t.TempDir()
	var sealed bytes.Buffer
	if err := Encrypt(&sealed, bytes.NewReader(plain), k, 99); err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "go.enc")
	_ = os.WriteFile(in, sealed.Bytes(), 0o600)
	script := `
$k = base64_decode($argv[1]); $in = fopen($argv[2], 'rb'); $mode = $argv[3];
if ($mode === 'decrypt') {
  fread($in, 18); $st = sodium_crypto_secretstream_xchacha20poly1305_init_pull(fread($in, 24), $k); $out = '';
  while (!feof($in)) { $c = fread($in, 1048576 + 17); if ($c === '') continue; [$m, $tag] = sodium_crypto_secretstream_xchacha20poly1305_pull($st, $c); $out .= $m; }
  echo $out;
} else {
  $data = stream_get_contents($in); [$st, $h] = sodium_crypto_secretstream_xchacha20poly1305_init_push($k);
  echo "LIFNA-BK2\0" . pack('P', 99) . $h;
  foreach (str_split($data, 1048576) as $i => $c) { $last = ($i + 1) * 1048576 >= strlen($data);
    echo sodium_crypto_secretstream_xchacha20poly1305_push($st, $c, '', $last ? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL : 0); }
}`
	out, err := exec.Command(php, "-r", script, base64.StdEncoding.EncodeToString(k), in, "decrypt").Output()
	if err != nil || !bytes.Equal(out, plain) {
		t.Fatalf("PHP could not decrypt the Go archive: %v", err)
	}

	plainPath := filepath.Join(dir, "plain")
	_ = os.WriteFile(plainPath, plain, 0o600)
	phpSealed, err := exec.Command(php, "-r", script, base64.StdEncoding.EncodeToString(k), plainPath, "encrypt").Output()
	if err != nil {
		t.Fatal(err)
	}
	var back bytes.Buffer
	if err := Decrypt(&back, bytes.NewReader(phpSealed), k, 99); err != nil || !bytes.Equal(back.Bytes(), plain) {
		t.Fatalf("Go could not decrypt the PHP archive: %v", err)
	}
}
