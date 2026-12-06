package internal

const (
	ApiUrl     = "https://api.cloudflareclient.com"
	ApiVersion = "v0a4471"
	ConnectSNI    = "consumer-masque.cloudflareclient.com"
	L4ConnectSNI  = "consumer-masque-proxy.cloudflareclient.com"
	ZeroTierSNI   = "zt-masque.cloudflareclient.com"
	L4ZeroTierSNI = "zt-masque-proxy.cloudflareclient.com"
	ConnectURI    = "https://cloudflareaccess.com"
	DefaultModel  = "PC"
	KeyTypeWg     = "curve25519"
	TunTypeWg     = "wireguard"
	KeyTypeMasque = "secp256r1"
	TunTypeMasque = "masque"
	DefaultLocale = "en_US"
	// DefaultInitialPacketSize gives QUIC DATAGRAMs headroom for 1280-byte IP
	// packets plus HTTP/3 Quarter-Stream-ID and CONNECT-IP Context-ID framing.
	DefaultInitialPacketSize uint16 = 1350
)

var Headers = map[string]string{
	"User-Agent":        "WARP for Android",
	"CF-Client-Version": "a-6.35-4471",
	"Content-Type":      "application/json; charset=UTF-8",
	"Connection":        "Keep-Alive",
}
