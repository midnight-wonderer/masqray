package internal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"math/big"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/go-ruby-strscan/strscan"
	"github.com/quic-go/quic-go"
)

// PortMapping represents a network port forwarding rule.
type PortMapping struct {
	BindAddress string // The address to bind the local port.
	LocalPort   int    // The local port number.
	RemoteIP    string // The remote destination IP address.
	RemotePort  int    // The remote destination port number.
}

// GenerateRandomAndroidSerial generates a random 8-byte Android-like device identifier
// and returns it as a hexadecimal string.
//
// Returns:
//   - string: A randomly generated 16-character hexadecimal serial number.
//   - error:  An error if random data generation fails.
func GenerateRandomAndroidSerial() (string, error) {
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return "", err
	}
	return hex.EncodeToString(serial), nil
}

// GenerateRandomWgPubkey generates a random 32-byte WireGuard like public key
// and returns it as a base64-encoded string.
//
// Returns:
//   - string: A randomly generated WireGuard like public key in base64 format.
//   - error:  An error if random data generation fails.
func GenerateRandomWgPubkey() (string, error) {
	publicKey := make([]byte, 32)
	if _, err := rand.Read(publicKey); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(publicKey), nil
}

// TimeAsCfString formats a given time.Time into a Cloudflare-compatible string format.
//
// The format follows the standard: "YYYY-MM-DDTHH:MM:SS.sss-07:00".
//
// Parameters:
//   - t: time.Time to format.
//
// Returns:
//   - string: The formatted time string.
func TimeAsCfString(t time.Time) string {
	return t.Format("2006-01-02T15:04:05.000-07:00")
}

// GenerateEcKeyPair generates a new ECDSA key pair using the P-256 curve.
//
// Returns:
//   - []byte: The marshalled private key in ASN.1 DER format.
//   - []byte: The marshalled public key in PKIX format.
//   - error:  An error if key generation or marshalling fails.
func GenerateEcKeyPair() ([]byte, []byte, error) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	marshalledPrivKey, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, nil, err
	}

	marshalledPubKey, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		return nil, nil, err
	}

	return marshalledPrivKey, marshalledPubKey, nil
}

// GenerateCert creates a self-signed certificate using the provided ECDSA private and public keys.
//
// The certificate is valid for 24 hours.
//
// Parameters:
//   - privKey: *ecdsa.PrivateKey - The private key to sign the certificate.
//   - pubKey: *ecdsa.PublicKey - The public key to include in the certificate.
//
// Returns:
//   - [][]byte: A slice containing the certificate in DER format.
//   - error:    An error if certificate generation fails.
func GenerateCert(privKey *ecdsa.PrivateKey, pubKey *ecdsa.PublicKey) ([][]byte, error) {
	cert, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(1 * 24 * time.Hour),
	}, &x509.Certificate{}, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, err
	}

	return [][]byte{cert}, nil
}

// DefaultQuicConfig returns a MASQUE-compatible default QUIC configuration.
//
// When initialPacketSize is 0, Path MTU Discovery remains enabled.
//
// Parameters:
//   - keepalivePeriod: time.Duration - The duration for sending QUIC keep-alive packets.
//   - initialPacketSize: uint16 - The custom initial size of QUIC packets (0 = auto with PMTU discovery).
//
// Returns:
//   - *quic.Config: A pointer to a configured QUIC configuration object.
func DefaultQuicConfig(keepalivePeriod time.Duration, initialPacketSize uint16) *quic.Config {
	cfg := &quic.Config{
		EnableDatagrams: true,
		KeepAlivePeriod: keepalivePeriod,
	}

	if initialPacketSize > 0 {
		cfg.InitialPacketSize = initialPacketSize
		cfg.DisablePathMTUDiscovery = true
	}

	return cfg
}

func scanPortMappingHost(ss *strscan.Scanner) (string, bool) {
	if _, ok := ss.Scan(`\[([^\[\]]+)\]`); ok {
		return ss.Group(1)
	}
	return ss.Scan(`[^:\[\]]+`)
}

func scanPortMappingPort(ss *strscan.Scanner) (int, bool) {
	raw, ok := ss.Scan(`[0-9]+`)
	if !ok {
		return 0, false
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p <= 0 || p > 65535 {
		return 0, false
	}
	return p, true
}

func scanPortMapping4(ss *strscan.Scanner) (bind string, localPort int, remoteHost string, remotePort int, ok bool) {
	if bind, ok = scanPortMappingHost(ss); !ok {
		return
	}
	if _, ok = ss.Skip(`:`); !ok {
		return
	}
	if localPort, ok = scanPortMappingPort(ss); !ok {
		return
	}
	if _, ok = ss.Skip(`:`); !ok {
		return
	}
	if remoteHost, ok = scanPortMappingHost(ss); !ok {
		return
	}
	if _, ok = ss.Skip(`:`); !ok {
		return
	}
	if remotePort, ok = scanPortMappingPort(ss); !ok {
		return
	}
	ok = ss.EOS()
	return
}

func scanPortMapping3(ss *strscan.Scanner) (localPort int, remoteHost string, remotePort int, ok bool) {
	if localPort, ok = scanPortMappingPort(ss); !ok {
		return
	}
	if _, ok = ss.Skip(`:`); !ok {
		return
	}
	if remoteHost, ok = scanPortMappingHost(ss); !ok {
		return
	}
	if _, ok = ss.Skip(`:`); !ok {
		return
	}
	if remotePort, ok = scanPortMappingPort(ss); !ok {
		return
	}
	ok = ss.EOS()
	return
}

// ParsePortMappings parses a port mapping string into one or more PortMappings.
//
// The expected format is: `[bind_address:]local_port:remote_host:remote_port`.
// When bind_address is omitted, one PortMapping is produced per address in
// defaultBinds (falling back to "localhost" when defaultBinds is empty).
func ParsePortMappings(port string, defaultBinds ...string) ([]PortMapping, error) {
	invalidPortError := errors.New("invalid port mapping format (expected format: [bind_address:]local_port:remote_host:remote_port)")

	ss := strscan.New(port)
	var bindSpecs []string
	var localPort int
	var remoteHost string
	var remotePort int

	if bind, lp, rh, rp, ok := scanPortMapping4(ss); ok {
		bindSpecs = []string{bind}
		localPort, remoteHost, remotePort = lp, rh, rp
	} else {
		ss.Reset()
		lp, rh, rp, ok := scanPortMapping3(ss)
		if !ok {
			return nil, invalidPortError
		}
		if len(defaultBinds) > 0 {
			bindSpecs = defaultBinds
		} else {
			bindSpecs = []string{"localhost"}
		}
		localPort, remoteHost, remotePort = lp, rh, rp
	}

	if net.ParseIP(remoteHost) == nil && !isValidHostname(remoteHost) {
		return nil, errors.New("invalid remote hostname/IP")
	}

	var err error
	remoteHost, err = resolveBindAddress(remoteHost)
	if err != nil {
		return nil, errors.New("invalid remote address: " + err.Error())
	}

	mappings := make([]PortMapping, 0, len(bindSpecs))
	for _, b := range bindSpecs {
		if b == "*" {
			b = "0.0.0.0" // Allow all interfaces
		}
		resolvedBind, err := resolveBindAddress(b)
		if err != nil {
			return nil, errors.New("invalid local address: " + err.Error())
		}
		mappings = append(mappings, PortMapping{
			BindAddress: resolvedBind,
			LocalPort:   localPort,
			RemoteIP:    remoteHost,
			RemotePort:  remotePort,
		})
	}

	return mappings, nil
}

// resolveBindAddress resolves a hostname or IP to its string representation.
//
// Parameters:
//   - addr: string - The hostname or IP.
//
// Returns:
//   - string: The resolved IP address.
//   - error:  An error if resolution fails.
func resolveBindAddress(addr string) (string, error) {
	if addr == "" {
		return "", errors.New("empty address")
	}
	tcpAddr, err := net.ResolveTCPAddr("tcp", net.JoinHostPort(addr, "0")) // Resolve the address
	if err != nil {
		return "", err
	}
	return tcpAddr.IP.String(), nil // Return resolved IP
}

// isValidHostname checks if a given hostname is valid.
// Pretty ugly for now, needs to be refactored.
//
// Parameters:
//   - hostname: string - The hostname to validate.
//
// Returns:
//   - bool: True if valid, false otherwise.
func isValidHostname(hostname string) bool {
	if hostname == "" {
		return false
	}
	for _, r := range hostname {
		if r <= ' ' || r > 127 {
			return false
		}
	}
	// Must contain at least one dot (.) unless it's "localhost"
	if hostname == "localhost" {
		return true
	}
	return strings.Contains(hostname, ".")
}

// LoginToBase64 encodes a username and password into a base64-encoded string in "username:password" format.
// This is commonly used for HTTP Basic Authentication.
//
// Parameters:
//   - username: string - The username to encode.
//   - password: string - The password to encode.
//
// Returns:
//   - string: The base64-encoded "username:password" string.
func LoginToBase64(username, password string) string {
	return base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
}

// CheckIfname validates a network interface name according to the following rules:
//   - Must not be empty.
//   - Should not exceed 15 characters (warning if it does).
//   - Should not contain non-ASCII characters (warning if it does).
//   - Should not contain invalid characters: '/', whitespace, or control characters.
//
// Parameters:
//   - name: string - The interface name to validate.
//
// Returns:
//   - error: An error if the name is invalid, or nil if valid.
func CheckIfname(name string) error {
	if name == "" {
		return errors.New("interface name cannot be empty")
	}

	if len(name) >= 16 {
		log.Printf("Warning: interface name '%s' is longer than %d characters", name, 16-1)
	}

	var invalidChar bool
	var hasWhitespace bool

	for _, r := range name {
		if r > 127 {
			invalidChar = true
			break
		}
		if r == '/' || r == ' ' || strings.ContainsRune("\t\n\v\f\r", r) {
			hasWhitespace = true
			break
		}
	}

	if invalidChar {
		log.Printf("Warning: interface name contains non-ASCII character")
	}

	if hasWhitespace {
		return errors.New("interface name contains invalid character: '/' or whitespace")
	}

	return nil
}
