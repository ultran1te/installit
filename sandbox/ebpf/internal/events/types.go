package events

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Binary event type constants (must match sandbox/ebpf/bpf/installit.c).
const (
	EventTypeExec  uint32 = 1
	EventTypeFile  uint32 = 2
	EventTypeTLS   uint32 = 3
	EventTypeNet   uint32 = 4
	EventTypeMemfd uint32 = 5
)

// File operation codes (must match sandbox/ebpf/bpf/installit.c).
const (
	FileOpRead      uint8 = 1
	FileOpWrite     uint8 = 2
	FileOpReadWrite uint8 = 3
	FileOpCreate    uint8 = 4
	FileOpChmod     uint8 = 5
	FileOpUnlink    uint8 = 6
	FileOpRename    uint8 = 7
)

// TLS library codes (must match sandbox/ebpf/bpf/installit.c).
const (
	TLSLibOpenSSL uint8 = 1
	TLSLibNode    uint8 = 2
	TLSLibGnuTLS  uint8 = 3
)

// TLS direction codes (must match sandbox/ebpf/bpf/installit.c).
const (
	TLSDirWrite uint8 = 1
	TLSDirRead  uint8 = 2
)

// Address families (Linux UAPI).
const (
	AFInet  uint16 = 2
	AFInet6 uint16 = 10
)

// Binary sizing constants (must match sandbox/ebpf/bpf/installit.c).
const (
	HeaderSize   = 24
	MaxPathLen   = 256
	MaxMemfdLen  = 128
	MaxArgvBuf   = 1024
	MaxTLSData   = 4096
	ExecEventLen = HeaderSize + MaxPathLen + 8 + MaxArgvBuf       // 1312
	FileEventLen = HeaderSize + 16 + MaxPathLen + MaxPathLen      // 552
	TLSEventLen  = HeaderSize + 8 + MaxTLSData                    // 4128
	NetEventLen  = HeaderSize + 8 + 16                            // 48
	MemfdEvtLen  = HeaderSize + MaxMemfdLen                       // 152
)

// ReadyEvent is emitted once all probes are attached.
type ReadyEvent struct {
	Type   string   `json:"type"`
	Probes []string `json:"probes"`
}

// ProcessExecEvent represents a process.exec JSONL event.
type ProcessExecEvent struct {
	Type   string   `json:"type"`
	TS     string   `json:"ts"`
	PID    uint32   `json:"pid"`
	PPID   uint32   `json:"ppid"`
	UID    uint32   `json:"uid"`
	Binary string   `json:"binary"`
	Argv   []string `json:"argv"`
	Cwd    string   `json:"cwd"`
}

// FileAccessEvent represents a file.access JSONL event.
type FileAccessEvent struct {
	Type    string  `json:"type"`
	TS      string  `json:"ts"`
	PID     uint32  `json:"pid"`
	Op      string  `json:"op"`
	Path    string  `json:"path"`
	NewPath string  `json:"new_path"`
	Mode    *uint32 `json:"mode,omitempty"`
}

// TLSDataEvent represents a tls.data JSONL event.
type TLSDataEvent struct {
	Type      string `json:"type"`
	TS        string `json:"ts"`
	PID       uint32 `json:"pid"`
	UID       uint32 `json:"uid"`
	Lib       string `json:"lib"`
	Direction string `json:"direction"`
	DataB64   string `json:"data_b64"`
	Len       int    `json:"len"`
}

// NetConnectEvent represents a net.connect JSONL event.
type NetConnectEvent struct {
	Type   string `json:"type"`
	TS     string `json:"ts"`
	PID    uint32 `json:"pid"`
	UID    uint32 `json:"uid"`
	IP     string `json:"ip"`
	Port   uint16 `json:"port"`
	Family string `json:"family"`
}

// MemfdCreateEvent represents a memfd.create JSONL event.
type MemfdCreateEvent struct {
	Type string `json:"type"`
	TS   string `json:"ts"`
	PID  uint32 `json:"pid"`
	UID  uint32 `json:"uid"`
	Name string `json:"name"`
}

// RawHeader is the decoded 24-byte BPF ringbuf event header.
type RawHeader struct {
	Type uint32
	PID  uint32
	PPID uint32
	UID  uint32
	TsNs uint64
}

// Decoder converts raw BPF ringbuf payloads into JSON-serializable telemetry events.
type Decoder struct {
	Resolver *PathResolver
	Now      func() time.Time
}

// NewDecoder constructs a Decoder with default UTC clock and optional PathResolver.
func NewDecoder(resolver *PathResolver) *Decoder {
	if resolver == nil {
		resolver = NewPathResolver(nil)
	}
	return &Decoder{
		Resolver: resolver,
		Now:      func() time.Time { return time.Now().UTC() },
	}
}

// Decode parses a raw BPF ringbuf sample into one of the typed JSONL event structs.
func (d *Decoder) Decode(raw []byte) (any, error) {
	if len(raw) < HeaderSize {
		return nil, fmt.Errorf("ringbuf record too short: %d < %d", len(raw), HeaderSize)
	}

	hdr := RawHeader{
		Type: binary.LittleEndian.Uint32(raw[0:4]),
		PID:  binary.LittleEndian.Uint32(raw[4:8]),
		PPID: binary.LittleEndian.Uint32(raw[8:12]),
		UID:  binary.LittleEndian.Uint32(raw[12:16]),
		TsNs: binary.LittleEndian.Uint64(raw[16:24]),
	}

	nowFn := d.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	ts := nowFn().UTC().Format(time.RFC3339Nano)

	switch hdr.Type {
	case EventTypeExec:
		return d.decodeExec(hdr, ts, raw)
	case EventTypeFile:
		return d.decodeFile(hdr, ts, raw)
	case EventTypeTLS:
		return d.decodeTLS(hdr, ts, raw)
	case EventTypeNet:
		return d.decodeNet(hdr, ts, raw)
	case EventTypeMemfd:
		return d.decodeMemfd(hdr, ts, raw)
	default:
		return nil, fmt.Errorf("unknown event type %d", hdr.Type)
	}
}

func (d *Decoder) decodeExec(hdr RawHeader, ts string, raw []byte) (*ProcessExecEvent, error) {
	if len(raw) < ExecEventLen {
		return nil, fmt.Errorf("exec event too short: %d < %d", len(raw), ExecEventLen)
	}

	binStr := cString(raw[24 : 24+MaxPathLen])
	argc := binary.LittleEndian.Uint32(raw[280:284])
	argvLen := binary.LittleEndian.Uint32(raw[284:288])
	if argvLen > MaxArgvBuf {
		argvLen = MaxArgvBuf
	}

	argv := parseArgv(raw[288:288+argvLen], int(argc))
	cwd := ""
	if d.Resolver != nil {
		cwd = d.Resolver.LookupCwd(hdr.PID)
	}

	return &ProcessExecEvent{
		Type:   "process.exec",
		TS:     ts,
		PID:    hdr.PID,
		PPID:   hdr.PPID,
		UID:    hdr.UID,
		Binary: binStr,
		Argv:   argv,
		Cwd:    cwd,
	}, nil
}

func (d *Decoder) decodeFile(hdr RawHeader, ts string, raw []byte) (*FileAccessEvent, error) {
	if len(raw) < FileEventLen {
		return nil, fmt.Errorf("file event too short: %d < %d", len(raw), FileEventLen)
	}

	opCode := raw[24]
	opStr, ok := fileOpString(opCode)
	if !ok {
		return nil, fmt.Errorf("unknown file op code %d", opCode)
	}
	dfd := int32(binary.LittleEndian.Uint32(raw[28:32]))
	newDfd := int32(binary.LittleEndian.Uint32(raw[32:36]))
	rawMode := binary.LittleEndian.Uint32(raw[36:40])

	rawPath := cString(raw[40 : 40+MaxPathLen])
	rawNewPath := cString(raw[296 : 296+MaxPathLen])

	path := rawPath
	newPath := rawNewPath
	if d.Resolver != nil {
		if rawPath != "" {
			path = d.Resolver.Resolve(hdr.PID, dfd, rawPath)
		}
		if rawNewPath != "" {
			newPath = d.Resolver.Resolve(hdr.PID, newDfd, rawNewPath)
		}
	}

	var modePtr *uint32
	if opCode == FileOpChmod {
		modeVal := rawMode
		modePtr = &modeVal
	}

	return &FileAccessEvent{
		Type:    "file.access",
		TS:      ts,
		PID:     hdr.PID,
		Op:      opStr,
		Path:    path,
		NewPath: newPath,
		Mode:    modePtr,
	}, nil
}

func (d *Decoder) decodeTLS(hdr RawHeader, ts string, raw []byte) (*TLSDataEvent, error) {
	if len(raw) < HeaderSize+8 {
		return nil, fmt.Errorf("tls event too short: %d", len(raw))
	}

	libStr, ok := tlsLibString(raw[24])
	if !ok {
		return nil, fmt.Errorf("unknown tls lib code %d", raw[24])
	}
	dirStr, ok := tlsDirString(raw[25])
	if !ok {
		return nil, fmt.Errorf("unknown tls direction code %d", raw[25])
	}

	dataLen := binary.LittleEndian.Uint32(raw[28:32])
	if dataLen > MaxTLSData {
		dataLen = MaxTLSData
	}
	avail := len(raw) - 32
	if int(dataLen) > avail {
		return nil, fmt.Errorf("tls payload truncated: declared %d, available %d", dataLen, avail)
	}

	payload := raw[32 : 32+dataLen]
	return &TLSDataEvent{
		Type:      "tls.data",
		TS:        ts,
		PID:       hdr.PID,
		UID:       hdr.UID,
		Lib:       libStr,
		Direction: dirStr,
		DataB64:   base64.StdEncoding.EncodeToString(payload),
		Len:       len(payload),
	}, nil
}

func (d *Decoder) decodeNet(hdr RawHeader, ts string, raw []byte) (*NetConnectEvent, error) {
	if len(raw) < NetEventLen {
		return nil, fmt.Errorf("net event too short: %d < %d", len(raw), NetEventLen)
	}

	family := binary.LittleEndian.Uint16(raw[24:26])
	port := binary.LittleEndian.Uint16(raw[26:28])

	var ipStr, famStr string
	switch family {
	case AFInet:
		var addr4 [4]byte
		copy(addr4[:], raw[32:36])
		ipStr = netip.AddrFrom4(addr4).String()
		famStr = "ipv4"
	case AFInet6:
		var addr6 [16]byte
		copy(addr6[:], raw[32:48])
		ipStr = netip.AddrFrom16(addr6).String()
		famStr = "ipv6"
	default:
		return nil, errors.New("unsupported address family")
	}

	return &NetConnectEvent{
		Type:   "net.connect",
		TS:     ts,
		PID:    hdr.PID,
		UID:    hdr.UID,
		IP:     ipStr,
		Port:   port,
		Family: famStr,
	}, nil
}

func (d *Decoder) decodeMemfd(hdr RawHeader, ts string, raw []byte) (*MemfdCreateEvent, error) {
	if len(raw) < MemfdEvtLen {
		return nil, fmt.Errorf("memfd event too short: %d < %d", len(raw), MemfdEvtLen)
	}

	return &MemfdCreateEvent{
		Type: "memfd.create",
		TS:   ts,
		PID:  hdr.PID,
		UID:  hdr.UID,
		Name: cString(raw[24 : 24+MaxMemfdLen]),
	}, nil
}

func cString(b []byte) string {
	if idx := bytes.IndexByte(b, 0); idx >= 0 {
		return string(b[:idx])
	}
	return string(b)
}

func parseArgv(buf []byte, argc int) []string {
	out := make([]string, 0, argc)
	if len(buf) == 0 {
		return out
	}
	parts := bytes.Split(buf, []byte{0})
	for _, p := range parts {
		if len(p) == 0 {
			continue
		}
		out = append(out, string(p))
		if argc > 0 && len(out) >= argc {
			break
		}
	}
	return out
}

func fileOpString(op uint8) (string, bool) {
	switch op {
	case FileOpRead:
		return "read", true
	case FileOpWrite:
		return "write", true
	case FileOpReadWrite:
		return "readwrite", true
	case FileOpCreate:
		return "create", true
	case FileOpChmod:
		return "chmod", true
	case FileOpUnlink:
		return "unlink", true
	case FileOpRename:
		return "rename", true
	default:
		return "", false
	}
}

func tlsLibString(lib uint8) (string, bool) {
	switch lib {
	case TLSLibOpenSSL:
		return "openssl", true
	case TLSLibNode:
		return "node", true
	case TLSLibGnuTLS:
		return "gnutls", true
	default:
		return "", false
	}
}

func tlsDirString(dir uint8) (string, bool) {
	switch dir {
	case TLSDirWrite:
		return "write", true
	case TLSDirRead:
		return "read", true
	default:
		return "", false
	}
}
