package callgraph

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// StructField defines one typed field at a byte offset inside a StructDef.
type StructField struct {
	Offset   int      `json:"offset"`
	Name     string   `json:"name"`
	Type     string   `json:"type"` // int8|uint8|int16|uint16|int32|uint32|int64|uint64|float32|float64|bool|ptr|cstring|bytes|protobuf|tlv
	Size     int      `json:"size,omitempty"`
	Endian   string   `json:"endian,omitempty"` // little | big
	Comment  string   `json:"comment,omitempty"`
	NodeRefs []string `json:"node_refs,omitempty"`
	Verified bool     `json:"verified,omitempty"`
}

// StructDef is a ReClass-style memory struct or wire-protocol layout definition.
type StructDef struct {
	ID           string        `json:"id"`
	TargetID     string        `json:"target_id"`
	Name         string        `json:"name"`
	BaseAddr     string        `json:"base_addr,omitempty"`
	ProtocolHint string        `json:"protocol_hint,omitempty"`
	Fields       []StructField `json:"fields"`
	UpdatedAt    time.Time     `json:"updated_at,omitempty"`
}

// DecodedField holds the live decoded value of one StructField against a byte buffer.
type DecodedField struct {
	Offset     int     `json:"offset"`
	Name       string  `json:"name"`
	Type       string  `json:"type"`
	RawHex     string  `json:"raw_hex"`
	Value      string  `json:"value"`
	Confidence float64 `json:"confidence"`
	Warning    string  `json:"warning,omitempty"`
}

// parseHexBytes cleans common hex formatting (spaces, 0x prefixes, colons,
// commas, dashes, newlines) and decodes into raw bytes.
func parseHexBytes(hexStr string) ([]byte, error) {
	s := strings.TrimSpace(hexStr)
	if s == "" {
		return nil, errors.New("hex input is empty")
	}
	var cleaned strings.Builder
	cleaned.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '0' && i+1 < len(s) && (s[i+1] == 'x' || s[i+1] == 'X') {
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' || c == ':' || c == '-' || c == '_' {
			continue
		}
		cleaned.WriteByte(c)
	}
	raw := cleaned.String()
	if len(raw) == 0 {
		return nil, errors.New("hex input contains no hex digits")
	}
	if len(raw)%2 != 0 {
		return nil, fmt.Errorf("odd hex string length (%d digits)", len(raw))
	}
	data, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid hex bytes: %w", err)
	}
	return data, nil
}

// NormalizeStructFieldType maps common short type aliases (u8/u16/u32/u64,
// i8/i16/i32/i64, f32/f64, cstr/str) to canonical RevLab struct field types
// while preserving unknown custom types gracefully.
func NormalizeStructFieldType(t string) string {
	trimmed := strings.TrimSpace(t)
	if trimmed == "" {
		return ""
	}
	switch strings.ToLower(trimmed) {
	case "u8", "uint8", "byte":
		return "uint8"
	case "u16", "uint16":
		return "uint16"
	case "u32", "uint32":
		return "uint32"
	case "u64", "uint64":
		return "uint64"
	case "i8", "int8":
		return "int8"
	case "i16", "int16":
		return "int16"
	case "i32", "int32":
		return "int32"
	case "i64", "int64":
		return "int64"
	case "f32", "float32", "float":
		return "float32"
	case "f64", "float64", "double":
		return "float64"
	case "bool", "boolean":
		return "bool"
	case "ptr", "pointer", "uintptr":
		return "ptr"
	case "cstr", "str", "cstring", "string":
		return "cstring"
	case "bytes", "raw":
		return "bytes"
	case "protobuf", "proto":
		return "protobuf"
	case "tlv":
		return "tlv"
	default:
		return trimmed
	}
}

func fieldByteSize(f StructField, remaining int) int {
	t := NormalizeStructFieldType(f.Type)
	switch t {
	case "int8", "uint8", "bool":
		return 1
	case "int16", "uint16":
		return 2
	case "int32", "uint32", "float32":
		return 4
	case "int64", "uint64", "float64":
		return 8
	case "ptr":
		if f.Size == 4 {
			return 4
		}
		return 8
	case "cstring", "bytes", "protobuf", "tlv":
		if f.Size > 0 {
			if remaining > 0 && f.Size > remaining {
				return remaining
			}
			return f.Size
		}
		if remaining > 0 {
			return remaining
		}
		return 0
	default:
		if f.Size > 0 {
			return f.Size
		}
		return 4
	}
}

func byteOrder(endian string) binary.ByteOrder {
	if strings.EqualFold(strings.TrimSpace(endian), "big") || strings.EqualFold(strings.TrimSpace(endian), "be") {
		return binary.BigEndian
	}
	return binary.LittleEndian
}

// DecodeStructHex decodes hexStr according to def with optional default
// endianness ("little"|"big") and pointer size (4 or 8 bytes) applied to fields
// that do not explicitly specify them.
func DecodeStructHex(def StructDef, hexStr, endianness string, ptrSize int) ([]DecodedField, error) {
	cp := def
	cp.Fields = make([]StructField, len(def.Fields))
	copy(cp.Fields, def.Fields)
	defEndian := strings.TrimSpace(endianness)
	for i := range cp.Fields {
		cp.Fields[i].Type = NormalizeStructFieldType(cp.Fields[i].Type)
		if strings.TrimSpace(cp.Fields[i].Endian) == "" && defEndian != "" {
			cp.Fields[i].Endian = defEndian
		}
		if cp.Fields[i].Type == "ptr" && cp.Fields[i].Size == 0 && (ptrSize == 4 || ptrSize == 8) {
			cp.Fields[i].Size = ptrSize
		}
	}
	return DecodeHexBytes(cp, hexStr)
}

// DecodeHexBytes decodes hexStr according to def's field layout, supporting
// little/big endian integers, IEEE754 floats, pointers, booleans, C strings,
// raw bytes, Protobuf wire inspection, and TLV framing previews.
func DecodeHexBytes(def StructDef, hexStr string) ([]DecodedField, error) {
	data, err := parseHexBytes(hexStr)
	if err != nil {
		return nil, err
	}

	fields := make([]StructField, len(def.Fields))
	copy(fields, def.Fields)
	sort.SliceStable(fields, func(i, j int) bool {
		return fields[i].Offset < fields[j].Offset
	})

	out := make([]DecodedField, 0, len(fields))
	for _, f := range fields {
		t := NormalizeStructFieldType(f.Type)
		if t == "" {
			t = "uint32"
		}
		f.Type = t
		name := strings.TrimSpace(f.Name)
		if name == "" {
			name = fmt.Sprintf("field_%x", f.Offset)
		}
		df := DecodedField{
			Offset:     f.Offset,
			Name:       name,
			Type:       t,
			Confidence: 0.9,
		}
		if f.Verified {
			df.Confidence = 1.0
		}

		if f.Offset < 0 || f.Offset >= len(data) {
			df.Confidence = 0.0
			df.Warning = fmt.Sprintf("offset 0x%x out of bounds (buffer size %d bytes)", f.Offset, len(data))
			out = append(out, df)
			continue
		}

		rem := data[f.Offset:]
		bo := byteOrder(f.Endian)

		switch t {
		case "int8":
			df.RawHex = hex.EncodeToString(rem[:1])
			df.Value = strconv.FormatInt(int64(int8(rem[0])), 10)

		case "uint8":
			df.RawHex = hex.EncodeToString(rem[:1])
			df.Value = fmt.Sprintf("%d (0x%02x)", rem[0], rem[0])

		case "bool":
			df.RawHex = hex.EncodeToString(rem[:1])
			if rem[0] == 0 {
				df.Value = "false"
			} else if rem[0] == 1 {
				df.Value = "true"
			} else {
				df.Value = fmt.Sprintf("true (0x%02x)", rem[0])
				df.Confidence = 0.45
				df.Warning = fmt.Sprintf("non-canonical bool byte 0x%02x", rem[0])
			}

		case "int16":
			if len(rem) < 2 {
				df.RawHex = hex.EncodeToString(rem)
				df.Confidence = 0.1
				df.Warning = fmt.Sprintf("need 2 bytes for int16, only %d remaining", len(rem))
			} else {
				df.RawHex = hex.EncodeToString(rem[:2])
				df.Value = strconv.FormatInt(int64(int16(bo.Uint16(rem[:2]))), 10)
			}

		case "uint16":
			if len(rem) < 2 {
				df.RawHex = hex.EncodeToString(rem)
				df.Confidence = 0.1
				df.Warning = fmt.Sprintf("need 2 bytes for uint16, only %d remaining", len(rem))
			} else {
				v := bo.Uint16(rem[:2])
				df.RawHex = hex.EncodeToString(rem[:2])
				df.Value = fmt.Sprintf("%d (0x%04x)", v, v)
			}

		case "int32":
			if len(rem) < 4 {
				df.RawHex = hex.EncodeToString(rem)
				df.Confidence = 0.1
				df.Warning = fmt.Sprintf("need 4 bytes for int32, only %d remaining", len(rem))
			} else {
				df.RawHex = hex.EncodeToString(rem[:4])
				df.Value = strconv.FormatInt(int64(int32(bo.Uint32(rem[:4]))), 10)
			}

		case "uint32":
			if len(rem) < 4 {
				df.RawHex = hex.EncodeToString(rem)
				df.Confidence = 0.1
				df.Warning = fmt.Sprintf("need 4 bytes for uint32, only %d remaining", len(rem))
			} else {
				v := bo.Uint32(rem[:4])
				df.RawHex = hex.EncodeToString(rem[:4])
				df.Value = fmt.Sprintf("%d (0x%08x)", v, v)
			}

		case "int64":
			if len(rem) < 8 {
				df.RawHex = hex.EncodeToString(rem)
				df.Confidence = 0.1
				df.Warning = fmt.Sprintf("need 8 bytes for int64, only %d remaining", len(rem))
			} else {
				df.RawHex = hex.EncodeToString(rem[:8])
				df.Value = strconv.FormatInt(int64(bo.Uint64(rem[:8])), 10)
			}

		case "uint64":
			if len(rem) < 8 {
				df.RawHex = hex.EncodeToString(rem)
				df.Confidence = 0.1
				df.Warning = fmt.Sprintf("need 8 bytes for uint64, only %d remaining", len(rem))
			} else {
				v := bo.Uint64(rem[:8])
				df.RawHex = hex.EncodeToString(rem[:8])
				df.Value = fmt.Sprintf("%d (0x%016x)", v, v)
			}

		case "float32":
			if len(rem) < 4 {
				df.RawHex = hex.EncodeToString(rem)
				df.Confidence = 0.1
				df.Warning = fmt.Sprintf("need 4 bytes for float32, only %d remaining", len(rem))
			} else {
				bits := bo.Uint32(rem[:4])
				v := math.Float32frombits(bits)
				df.RawHex = hex.EncodeToString(rem[:4])
				df.Value = strconv.FormatFloat(float64(v), 'g', 7, 32)
				if math.IsNaN(float64(v)) || math.IsInf(float64(v), 0) {
					df.Confidence = 0.35
					df.Warning = "non-finite IEEE754 float32"
				}
			}

		case "float64":
			if len(rem) < 8 {
				df.RawHex = hex.EncodeToString(rem)
				df.Confidence = 0.1
				df.Warning = fmt.Sprintf("need 8 bytes for float64, only %d remaining", len(rem))
			} else {
				bits := bo.Uint64(rem[:8])
				v := math.Float64frombits(bits)
				df.RawHex = hex.EncodeToString(rem[:8])
				df.Value = strconv.FormatFloat(v, 'g', 15, 64)
				if math.IsNaN(v) || math.IsInf(v, 0) {
					df.Confidence = 0.35
					df.Warning = "non-finite IEEE754 float64"
				}
			}

		case "ptr":
			width := 8
			if f.Size == 4 {
				width = 4
			}
			if len(rem) < width {
				df.RawHex = hex.EncodeToString(rem)
				df.Confidence = 0.1
				df.Warning = fmt.Sprintf("need %d bytes for ptr, only %d remaining", width, len(rem))
			} else {
				df.RawHex = hex.EncodeToString(rem[:width])
				var addr uint64
				if width == 4 {
					addr = uint64(bo.Uint32(rem[:4]))
					df.Value = fmt.Sprintf("0x%08x", addr)
				} else {
					addr = bo.Uint64(rem[:8])
					df.Value = fmt.Sprintf("0x%016x", addr)
				}
				if addr == 0 {
					df.Warning = "null pointer"
				} else if width == 8 && addr > 0x0000ffffffffffff && addr < 0xffff000000000000 {
					df.Confidence = 0.4
					df.Warning = "non-canonical 64-bit pointer address"
				}
			}

		case "cstring":
			window := rem
			if f.Size > 0 && f.Size < len(window) {
				window = window[:f.Size]
			}
			nulIdx := bytes.IndexByte(window, 0)
			var slice []byte
			if nulIdx >= 0 {
				slice = window[:nulIdx]
				df.RawHex = hex.EncodeToString(window[:nulIdx+1])
			} else {
				slice = window
				df.RawHex = hex.EncodeToString(window)
				df.Warning = "missing NUL terminator within bounds"
				df.Confidence = 0.65
			}
			if !utf8.Valid(slice) {
				df.Confidence = 0.35
				df.Warning = appendWarning(df.Warning, "contains non-UTF-8 bytes")
			} else if !isMostlyPrintable(slice) {
				df.Confidence = 0.45
				df.Warning = appendWarning(df.Warning, "contains non-printable control characters")
			}
			df.Value = strconv.Quote(string(slice))

		case "bytes":
			n := len(rem)
			if f.Size > 0 && f.Size < n {
				n = f.Size
			}
			slice := rem[:n]
			df.RawHex = hex.EncodeToString(slice)
			df.Value = fmt.Sprintf("[%d bytes] %s", len(slice), asciiPreview(slice, 32))
			if f.Size > len(rem) {
				df.Warning = fmt.Sprintf("requested %d bytes, truncated to %d", f.Size, len(rem))
				df.Confidence = 0.5
			}

		case "protobuf":
			n := len(rem)
			if f.Size > 0 && f.Size < n {
				n = f.Size
			}
			slice := rem[:n]
			df.RawHex = hex.EncodeToString(slice)
			summary, conf, warn := decodeProtobufPreview(slice)
			df.Value = summary
			df.Confidence = conf
			df.Warning = warn

		case "tlv":
			n := len(rem)
			if f.Size > 0 && f.Size < n {
				n = f.Size
			}
			slice := rem[:n]
			df.RawHex = hex.EncodeToString(slice)
			summary, conf, warn := decodeTLVPreview(slice, bo)
			df.Value = summary
			df.Confidence = conf
			df.Warning = warn

		default:
			n := fieldByteSize(f, len(rem))
			if n > len(rem) {
				n = len(rem)
			}
			df.RawHex = hex.EncodeToString(rem[:n])
			df.Value = "0x" + df.RawHex
			df.Confidence = 0.3
			df.Warning = fmt.Sprintf("unknown field type %q; shown as raw hex", f.Type)
		}

		out = append(out, df)
	}
	return out, nil
}

func decodeProtobufPreview(buf []byte) (value string, confidence float64, warning string) {
	if len(buf) == 0 {
		return "(empty protobuf)", 0.2, "empty protobuf slice"
	}
	var fields []string
	pos := 0
	for pos < len(buf) && len(fields) < 32 {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			warning = fmt.Sprintf("invalid varint tag at +0x%x", pos)
			break
		}
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 0 || fieldNum > (1<<29-1) {
			warning = fmt.Sprintf("invalid protobuf field number %d at +0x%x", fieldNum, pos)
			break
		}
		pos += n

		switch wireType {
		case 0: // varint
			v, vn := binary.Uvarint(buf[pos:])
			if vn <= 0 {
				warning = fmt.Sprintf("truncated varint for field %d", fieldNum)
				pos = len(buf)
				continue
			}
			pos += vn
			fields = append(fields, fmt.Sprintf("f%d(varint)=%d", fieldNum, v))
		case 1: // 64-bit
			if pos+8 > len(buf) {
				warning = fmt.Sprintf("truncated fixed64 for field %d", fieldNum)
				pos = len(buf)
				continue
			}
			v := binary.LittleEndian.Uint64(buf[pos : pos+8])
			pos += 8
			fields = append(fields, fmt.Sprintf("f%d(fixed64)=0x%x", fieldNum, v))
		case 2: // length-delimited
			l, ln := binary.Uvarint(buf[pos:])
			if ln <= 0 || l > uint64(len(buf)-pos-ln) {
				warning = fmt.Sprintf("truncated length-delimited field %d", fieldNum)
				pos = len(buf)
				continue
			}
			pos += ln
			sub := buf[pos : pos+int(l)]
			pos += int(l)
			if utf8.Valid(sub) && isMostlyPrintable(sub) && len(sub) > 0 {
				fields = append(fields, fmt.Sprintf("f%d(str)=%s", fieldNum, strconv.Quote(truncateRunes(string(sub), 48))))
			} else {
				fields = append(fields, fmt.Sprintf("f%d(bytes[%d])=%s", fieldNum, len(sub), truncateRunes(hex.EncodeToString(sub), 32)))
			}
		case 5: // 32-bit
			if pos+4 > len(buf) {
				warning = fmt.Sprintf("truncated fixed32 for field %d", fieldNum)
				pos = len(buf)
				continue
			}
			v := binary.LittleEndian.Uint32(buf[pos : pos+4])
			pos += 4
			fields = append(fields, fmt.Sprintf("f%d(fixed32)=0x%x", fieldNum, v))
		default:
			warning = fmt.Sprintf("unsupported protobuf wire type %d at field %d", wireType, fieldNum)
			pos = len(buf)
		}
	}

	if len(fields) == 0 {
		return "(not valid protobuf)", 0.15, firstNonEmpty(warning, "no valid protobuf fields decoded")
	}
	conf := 0.92
	if warning != "" {
		conf = 0.55
	}
	return strings.Join(fields, ", "), conf, warning
}

func decodeTLVPreview(buf []byte, bo binary.ByteOrder) (value string, confidence float64, warning string) {
	if len(buf) < 2 {
		return "(truncated tlv)", 0.15, "need at least 2 bytes for TLV header"
	}
	// Try 1-byte Tag + 1-byte Len first; if that fails cleanly and len >= 4, try 2-byte Tag + 2-byte Len.
	if items, warn, consumed := parseTLV1B(buf); len(items) > 0 && (warn == "" || consumed == len(buf)) {
		conf := 0.9
		if warn != "" {
			conf = 0.55
		}
		return strings.Join(items, "; "), conf, warn
	}
	if len(buf) >= 4 {
		items, warn, _ := parseTLV2B(buf, bo)
		if len(items) > 0 {
			conf := 0.85
			if warn != "" {
				conf = 0.5
			}
			return strings.Join(items, "; "), conf, warn
		}
	}
	// Fall back to 1-byte partial preview with warning.
	items, warn, _ := parseTLV1B(buf)
	if len(items) > 0 {
		return strings.Join(items, "; "), 0.5, warn
	}
	return "(unrecognized tlv)", 0.2, firstNonEmpty(warn, "TLV length exceeds remaining buffer")
}

func parseTLV1B(buf []byte) ([]string, string, int) {
	var items []string
	var warn string
	pos := 0
	for pos < len(buf) && len(items) < 32 {
		if pos+2 > len(buf) {
			warn = fmt.Sprintf("trailing %d byte(s) after TLV records", len(buf)-pos)
			break
		}
		tag := buf[pos]
		l := int(buf[pos+1])
		pos += 2
		if pos+l > len(buf) {
			warn = fmt.Sprintf("TLV tag 0x%02x declares length %d, only %d remaining", tag, l, len(buf)-pos)
			break
		}
		val := buf[pos : pos+l]
		pos += l
		items = append(items, fmt.Sprintf("T=0x%02x L=%d V=%s", tag, l, formatBytesOrText(val)))
	}
	return items, warn, pos
}

func parseTLV2B(buf []byte, bo binary.ByteOrder) ([]string, string, int) {
	var items []string
	var warn string
	pos := 0
	for pos < len(buf) && len(items) < 32 {
		if pos+4 > len(buf) {
			warn = fmt.Sprintf("trailing %d byte(s) after 2B-TLV records", len(buf)-pos)
			break
		}
		tag := bo.Uint16(buf[pos : pos+2])
		l := int(bo.Uint16(buf[pos+2 : pos+4]))
		pos += 4
		if pos+l > len(buf) {
			warn = fmt.Sprintf("TLV tag 0x%04x declares length %d, only %d remaining", tag, l, len(buf)-pos)
			break
		}
		val := buf[pos : pos+l]
		pos += l
		items = append(items, fmt.Sprintf("T=0x%04x L=%d V=%s", tag, l, formatBytesOrText(val)))
	}
	return items, warn, pos
}

func formatBytesOrText(b []byte) string {
	if len(b) == 0 {
		return `""`
	}
	if utf8.Valid(b) && isMostlyPrintable(b) {
		return strconv.Quote(truncateRunes(string(b), 32))
	}
	return "0x" + truncateRunes(hex.EncodeToString(b), 32)
}

// InferStructOptions configures endianness and pointer width for
// InferStructFieldsWithOptions.
type InferStructOptions struct {
	Endianness string `json:"endianness,omitempty"` // "little" (default) | "big"
	PtrSize    int    `json:"ptr_size,omitempty"`   // 4 | 8 (default 8)
}

// InferStructFields performs one-click heuristic layout inference from a raw
// hex dump using little-endian byte order and 64-bit pointers.
func InferStructFields(hexStr string) []StructField {
	return InferStructFieldsWithOptions(hexStr, InferStructOptions{
		Endianness: "little",
		PtrSize:    8,
	})
}

// InferStructFieldsWithOptions performs heuristic layout inference from a raw
// hex dump with configurable endianness ("little"|"big") and pointer width (4|8).
func InferStructFieldsWithOptions(hexStr string, opts InferStructOptions) []StructField {
	data, err := parseHexBytes(hexStr)
	if err != nil || len(data) == 0 {
		return nil
	}

	endian := "little"
	if isBigEndian(opts.Endianness) {
		endian = "big"
	}
	bo := byteOrder(endian)
	ptrSize := 8
	if opts.PtrSize == 4 {
		ptrSize = 4
	}

	// Whole-buffer Protobuf detection when buffer starts with a clean wire tag
	// and decodes completely without errors.
	if len(data) >= 3 && looksLikeProtobuf(data) {
		return []StructField{
			{
				Offset:  0,
				Name:    "pb_payload",
				Type:    "protobuf",
				Size:    len(data),
				Endian:  endian,
				Comment: "auto-inferred protobuf wire message",
			},
		}
	}

	isLikelyPtrAt := func(buf []byte) (uint64, bool) {
		if ptrSize == 4 {
			if len(buf) < 4 {
				return 0, false
			}
			v32 := bo.Uint32(buf[:4])
			return uint64(v32), isLikelyUserlandPtr32(v32)
		}
		if len(buf) < 8 {
			return 0, false
		}
		v64 := bo.Uint64(buf[:8])
		return v64, isLikelyUserlandPtr(v64)
	}

	var fields []StructField
	off := 0
	for off < len(data) {
		rem := data[off:]

		// 1. NUL-terminated printable ASCII C string (>= 4 printable bytes).
		if strLen := detectCStringAt(rem); strLen >= 4 {
			total := strLen + 1 // include NUL
			fields = append(fields, StructField{
				Offset:  off,
				Name:    fmt.Sprintf("str_%x", off),
				Type:    "cstring",
				Size:    total,
				Endian:  endian,
				Comment: fmt.Sprintf("auto-inferred cstring (%d bytes)", total),
			})
			off += total
			// Re-align after variable-length C strings so struct alignment
			// padding does not misalign subsequent scalars or pointers.
			if off < len(data) && off%ptrSize != 0 {
				alignedPtr := (off + ptrSize - 1) &^ (ptrSize - 1)
				aligned4 := (off + 3) &^ 3
				_, nextIsPtr := false, false
				if alignedPtr+ptrSize <= len(data) {
					_, nextIsPtr = isLikelyPtrAt(data[alignedPtr : alignedPtr+ptrSize])
				}
				if alignedPtr+ptrSize <= len(data) && isAllZeroBytes(data[off:alignedPtr]) && nextIsPtr {
					off = alignedPtr
				} else if off%4 != 0 && aligned4 <= len(data) && isAllZeroBytes(data[off:aligned4]) {
					off = aligned4
				} else if alignedPtr+ptrSize <= len(data) && nextIsPtr {
					gap := alignedPtr - off
					fields = append(fields, StructField{
						Offset:  off,
						Name:    fmt.Sprintf("pad_%x", off),
						Type:    "bytes",
						Size:    gap,
						Endian:  endian,
						Comment: fmt.Sprintf("alignment padding (%d bytes)", gap),
					})
					off = alignedPtr
				}
			}
			continue
		}

		// 2. Pointer-aligned userland pointer heuristic (64-bit or 32-bit).
		if off%ptrSize == 0 && len(rem) >= ptrSize {
			if addr, ok := isLikelyPtrAt(rem); ok {
				fields = append(fields, StructField{
					Offset:  off,
					Name:    fmt.Sprintf("ptr_%x", off),
					Type:    "ptr",
					Size:    ptrSize,
					Endian:  endian,
					Comment: fmt.Sprintf("auto-inferred %d-bit pointer (0x%x)", ptrSize*8, addr),
				})
				off += ptrSize
				continue
			}
		}

		// 3. 4-byte float32 or uint32.
		if len(rem) >= 4 {
			u32 := bo.Uint32(rem[:4])
			f32 := math.Float32frombits(u32)
			if isPlausibleFloat32(u32, f32) {
				fields = append(fields, StructField{
					Offset:  off,
					Name:    fmt.Sprintf("f32_%x", off),
					Type:    "float32",
					Size:    4,
					Endian:  endian,
					Comment: fmt.Sprintf("auto-inferred float32 (~%g)", f32),
				})
			} else {
				fields = append(fields, StructField{
					Offset:  off,
					Name:    fmt.Sprintf("u32_%x", off),
					Type:    "uint32",
					Size:    4,
					Endian:  endian,
					Comment: fmt.Sprintf("auto-inferred uint32 (%d / 0x%08x)", u32, u32),
				})
			}
			off += 4
			continue
		}

		// 4. 2-byte uint16.
		if len(rem) >= 2 {
			u16 := bo.Uint16(rem[:2])
			fields = append(fields, StructField{
				Offset:  off,
				Name:    fmt.Sprintf("u16_%x", off),
				Type:    "uint16",
				Size:    2,
				Endian:  endian,
				Comment: fmt.Sprintf("auto-inferred uint16 (%d)", u16),
			})
			off += 2
			continue
		}

		// 5. Trailing 1-byte uint8/bool.
		b := rem[0]
		t := "uint8"
		if b <= 1 {
			t = "bool"
		}
		fields = append(fields, StructField{
			Offset: off,
			Name:   fmt.Sprintf("u8_%x", off),
			Type:   t,
			Size:   1,
			Endian: endian,
		})
		off++
	}
	return fields
}

func looksLikeProtobuf(buf []byte) bool {
	pos := 0
	count := 0
	hasLengthDelimitedOrMulti := false
	for pos < len(buf) {
		tag, n := binary.Uvarint(buf[pos:])
		if n <= 0 {
			return false
		}
		fieldNum := tag >> 3
		wireType := tag & 0x7
		if fieldNum == 0 || fieldNum > 1000 {
			return false
		}
		pos += n
		switch wireType {
		case 0:
			_, vn := binary.Uvarint(buf[pos:])
			if vn <= 0 {
				return false
			}
			pos += vn
		case 1:
			if pos+8 > len(buf) {
				return false
			}
			pos += 8
		case 2:
			l, ln := binary.Uvarint(buf[pos:])
			if ln <= 0 || l > uint64(len(buf)-pos-ln) {
				return false
			}
			pos += ln + int(l)
			hasLengthDelimitedOrMulti = true
		case 5:
			if pos+4 > len(buf) {
				return false
			}
			pos += 4
		default:
			return false
		}
		count++
	}
	return pos == len(buf) && (count >= 2 || hasLengthDelimitedOrMulti)
}

func isAllZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func detectCStringAt(buf []byte) int {
	for i := 0; i < len(buf) && i < 256; i++ {
		b := buf[i]
		if b == 0 {
			return i
		}
		if b < 0x20 || b >= 0x7f {
			return 0
		}
	}
	return 0
}

func isLikelyUserlandPtr(v uint64) bool {
	// Typical 64-bit Linux/Android/macOS/Windows userland canonical pointers
	// (4-byte aligned, non-zero upper 32 bits in user address range).
	if v&0x3 != 0 {
		return false
	}
	return v >= 0x0000000100000000 && v <= 0x00007fffffffffff
}

func isLikelyUserlandPtr32(v uint32) bool {
	// Typical 32-bit PE/ELF/ARM32/MIPS userland pointers (4-byte aligned,
	// avoiding small integers and the dense IEEE754 float32 exponent band 0x38..0x4f).
	if v&0x3 != 0 {
		return false
	}
	return (v >= 0x00400000 && v <= 0x37ffffff) || (v >= 0x70000000 && v <= 0x7ffffffc) || (v >= 0x80000000 && v <= 0xbffffffc)
}

func isPlausibleFloat32(bits uint32, f float32) bool {
	if bits == 0 || math.IsNaN(float64(f)) || math.IsInf(float64(f), 0) {
		return false
	}
	// Reject small integers that happen to look like denormals/tiny floats.
	if bits < 0x38000000 {
		return false
	}
	abs := math.Abs(float64(f))
	return abs >= 1e-4 && abs <= 1e7
}

// ExportCHeader exports def as a packed C struct header with explicit padding
// for offset gaps, deduplicated identifiers, union-wrapped overlapping spans
// (preventing offset drift), and inline field comments.
func ExportCHeader(def StructDef) string {
	structName := sanitizeCIdent(def.Name)
	if structName == "" {
		structName = "RevLabStruct"
	}
	fields := nonNegativeSortedStructFields(def.Fields)

	var b strings.Builder
	b.WriteString("#pragma once\n")
	b.WriteString("#include <stdint.h>\n")
	b.WriteString("#include <stdbool.h>\n\n")
	if def.BaseAddr != "" || def.ProtocolHint != "" {
		fmt.Fprintf(&b, "// Struct: %s", stripControlChars(def.Name))
		if def.BaseAddr != "" {
			fmt.Fprintf(&b, " | Base: %s", stripControlChars(def.BaseAddr))
		}
		if def.ProtocolHint != "" {
			fmt.Fprintf(&b, " | Protocol: %s", stripControlChars(def.ProtocolHint))
		}
		b.WriteString("\n")
	}
	b.WriteString("#pragma pack(push, 1)\n")
	fmt.Fprintf(&b, "typedef struct %s {\n", structName)

	usedNames := make(map[string]int, len(fields)*2)
	nextUniqueName := func(base string) string {
		if base == "" {
			base = "field"
		}
		usedNames[base]++
		if usedNames[base] == 1 {
			return base
		}
		cand := fmt.Sprintf("%s_%d", base, usedNames[base])
		for usedNames[cand] > 0 {
			usedNames[base]++
			cand = fmt.Sprintf("%s_%d", base, usedNames[base])
		}
		usedNames[cand] = 1
		return cand
	}

	fieldSize := func(f StructField) int {
		sz := fieldByteSize(f, f.Size)
		if sz <= 0 {
			return 1
		}
		return sz
	}

	cursor := 0
	for i := 0; i < len(fields); {
		f := fields[i]
		if f.Offset > cursor {
			pad := f.Offset - cursor
			padName := nextUniqueName(fmt.Sprintf("_pad_0x%x", cursor))
			fmt.Fprintf(&b, "    uint8_t %s[%d]; // +0x%x\n", padName, pad, cursor)
			cursor = f.Offset
		}

		// Collect an overlapping cluster starting at fields[i].
		groupStart := f.Offset
		groupEnd := f.Offset + fieldSize(f)
		j := i + 1
		for j < len(fields) && fields[j].Offset < groupEnd {
			if end := fields[j].Offset + fieldSize(fields[j]); end > groupEnd {
				groupEnd = end
			}
			j++
		}

		if j == i+1 {
			fname := sanitizeCIdent(f.Name)
			if fname == "" {
				fname = fmt.Sprintf("field_0x%x", f.Offset)
			}
			fname = nextUniqueName(fname)
			sz := fieldSize(f)
			decl := cFieldDecl(f, fname, sz)
			fmt.Fprintf(&b, "    %s; // +0x%x", decl, f.Offset)
			if c := stripControlChars(f.Comment); c != "" {
				fmt.Fprintf(&b, " - %s", c)
			}
			b.WriteString("\n")
			cursor = groupEnd
			i = j
			continue
		}

		// Overlapping fields: emit an anonymous union covering [groupStart, groupEnd)
		// so subsequent fields keep their exact byte offsets without drifting.
		fmt.Fprintf(&b, "    union { // WARNING: overlapping fields at +0x%x..+0x%x\n", groupStart, groupEnd)
		spanSize := groupEnd - groupStart
		spanCovered := false
		for k := i; k < j; k++ {
			ov := fields[k]
			sz := fieldSize(ov)
			fname := sanitizeCIdent(ov.Name)
			if fname == "" {
				fname = fmt.Sprintf("field_0x%x", ov.Offset)
			}
			fname = nextUniqueName(fname)
			decl := cFieldDecl(ov, fname, sz)
			rel := ov.Offset - groupStart
			if rel+sz == spanSize {
				spanCovered = true
			}
			if rel == 0 {
				fmt.Fprintf(&b, "        %s; // +0x%x", decl, ov.Offset)
			} else {
				wrapName := nextUniqueName(fmt.Sprintf("_ov_0x%x", ov.Offset))
				fmt.Fprintf(&b, "        struct { uint8_t _skip[%d]; %s; } %s; // +0x%x", rel, decl, wrapName, ov.Offset)
			}
			if c := stripControlChars(ov.Comment); c != "" {
				fmt.Fprintf(&b, " - %s", c)
			}
			b.WriteString("\n")
		}
		if !spanCovered && spanSize > 0 {
			spanName := nextUniqueName(fmt.Sprintf("_span_0x%x", groupStart))
			fmt.Fprintf(&b, "        uint8_t %s[%d];\n", spanName, spanSize)
		}
		b.WriteString("    };\n")
		cursor = groupEnd
		i = j
	}

	fmt.Fprintf(&b, "} %s;\n", structName)
	b.WriteString("#pragma pack(pop)\n")
	return b.String()
}

func cFieldDecl(f StructField, name string, sz int) string {
	switch NormalizeStructFieldType(f.Type) {
	case "int8":
		return "int8_t " + name
	case "uint8":
		return "uint8_t " + name
	case "bool":
		return "bool " + name
	case "int16":
		return "int16_t " + name
	case "uint16":
		return "uint16_t " + name
	case "int32":
		return "int32_t " + name
	case "uint32":
		return "uint32_t " + name
	case "int64":
		return "int64_t " + name
	case "uint64":
		return "uint64_t " + name
	case "float32":
		return "float " + name
	case "float64":
		return "double " + name
	case "ptr":
		if f.Size == 4 {
			return "uint32_t " + name
		}
		return "uintptr_t " + name
	case "cstring":
		return fmt.Sprintf("char %s[%d]", name, sz)
	case "bytes", "protobuf", "tlv":
		return fmt.Sprintf("uint8_t %s[%d]", name, sz)
	default:
		return fmt.Sprintf("uint8_t %s[%d]", name, sz)
	}
}

// ExportPythonStruct exports def as a ready-to-run Python ctypes.Structure
// class with explicit padding, deduplicated identifiers, per-field endian
// overrides (never flipping the entire struct for a single big-endian field),
// overlap guards to prevent offset drift, and a convenience decode helper.
func ExportPythonStruct(def StructDef) string {
	className := sanitizeCIdent(def.Name)
	if className == "" {
		className = "RevLabStruct"
	}
	fields := nonNegativeSortedStructFields(def.Fields)

	beCount, leCount := 0, 0
	for _, f := range fields {
		if !isMultiByteEndianType(f.Type) {
			continue
		}
		if isBigEndian(f.Endian) {
			beCount++
		} else {
			leCount++
		}
	}
	baseIsBE := beCount > leCount && beCount > 0
	baseClass := "ctypes.LittleEndianStructure"
	if baseIsBE {
		baseClass = "ctypes.BigEndianStructure"
	}

	var b strings.Builder
	b.WriteString("import ctypes\n\n\n")
	fmt.Fprintf(&b, "class %s(%s):\n", className, baseClass)
	b.WriteString("    _pack_ = 1\n")
	b.WriteString("    _fields_ = [\n")

	usedNames := make(map[string]int, len(fields)*2)
	nextUniqueName := func(base string) string {
		if base == "" {
			base = "field"
		}
		usedNames[base]++
		if usedNames[base] == 1 {
			return base
		}
		cand := fmt.Sprintf("%s_%d", base, usedNames[base])
		for usedNames[cand] > 0 {
			usedNames[base]++
			cand = fmt.Sprintf("%s_%d", base, usedNames[base])
		}
		usedNames[cand] = 1
		return cand
	}

	cursor := 0
	for _, f := range fields {
		sz := fieldByteSize(f, f.Size)
		if sz <= 0 {
			sz = 1
		}
		fname := sanitizeCIdent(f.Name)
		if fname == "" {
			fname = fmt.Sprintf("field_0x%x", f.Offset)
		}
		if f.Offset < cursor {
			// Skip appending overlapping fields to _fields_ so subsequent offsets never drift.
			fmt.Fprintf(&b, "        # WARNING: overlapping field %q (%s, size=%d) at +0x%x overlaps previous field ending at +0x%x\n",
				fname, stripControlChars(f.Type), sz, f.Offset, cursor)
			continue
		}
		if f.Offset > cursor {
			pad := f.Offset - cursor
			padName := nextUniqueName(fmt.Sprintf("_pad_0x%x", cursor))
			fmt.Fprintf(&b, "        (%q, ctypes.c_uint8 * %d),  # +0x%x\n", padName, pad, cursor)
			cursor = f.Offset
		}
		fname = nextUniqueName(fname)
		pyType := pyCTypeForBase(f, sz, baseIsBE)
		fmt.Fprintf(&b, "        (%q, %s),  # +0x%x", fname, pyType, f.Offset)
		if c := stripControlChars(f.Comment); c != "" {
			fmt.Fprintf(&b, " - %s", c)
		}
		b.WriteString("\n")
		cursor = f.Offset + sz
	}

	b.WriteString("    ]\n\n")
	b.WriteString("    @classmethod\n")
	fmt.Fprintf(&b, "    def decode(cls, data: bytes) -> \"%s\":\n", className)
	b.WriteString("        return cls.from_buffer_copy(data)\n")
	return b.String()
}

func isBigEndian(endian string) bool {
	e := strings.TrimSpace(endian)
	return strings.EqualFold(e, "big") || strings.EqualFold(e, "be")
}

func isMultiByteEndianType(t string) bool {
	switch NormalizeStructFieldType(t) {
	case "int16", "uint16", "int32", "uint32", "int64", "uint64", "float32", "float64", "ptr":
		return true
	default:
		return false
	}
}

func pyCTypeForBase(f StructField, sz int, baseIsBE bool) string {
	base := pyCType(f, sz)
	if !isMultiByteEndianType(f.Type) {
		return base
	}
	fieldIsBE := isBigEndian(f.Endian)
	if fieldIsBE && !baseIsBE {
		return base + ".__ctype_be__"
	}
	if !fieldIsBE && baseIsBE {
		return base + ".__ctype_le__"
	}
	return base
}

func pyCType(f StructField, sz int) string {
	switch NormalizeStructFieldType(f.Type) {
	case "int8":
		return "ctypes.c_int8"
	case "uint8":
		return "ctypes.c_uint8"
	case "bool":
		return "ctypes.c_bool"
	case "int16":
		return "ctypes.c_int16"
	case "uint16":
		return "ctypes.c_uint16"
	case "int32":
		return "ctypes.c_int32"
	case "uint32":
		return "ctypes.c_uint32"
	case "int64":
		return "ctypes.c_int64"
	case "uint64":
		return "ctypes.c_uint64"
	case "float32":
		return "ctypes.c_float"
	case "float64":
		return "ctypes.c_double"
	case "ptr":
		if f.Size == 4 {
			return "ctypes.c_uint32"
		}
		return "ctypes.c_uint64"
	case "cstring":
		return fmt.Sprintf("ctypes.c_char * %d", sz)
	default:
		return fmt.Sprintf("ctypes.c_uint8 * %d", sz)
	}
}

var (
	// Matches offset expressions such as [rax+0x34], (a1 + 0x34), base + 52.
	offsetExprRe = regexp.MustCompile(`(\[[A-Za-z_][A-Za-z0-9_]*\s*\+\s*(?:0[xX][0-9a-fA-F]+|\d+)\]|(?:[A-Za-z_][A-Za-z0-9_]*\s*\+\s*)(0[xX][0-9a-fA-F]+|\d+))`)
	hexOrDecRe   = regexp.MustCompile(`(0[xX][0-9a-fA-F]+|\d+)$`)
)

// AnnotatePseudocodeOffsets annotates offset expressions like `[base+0x34]` or
// `a1 + 0x34` in pseudocode with matching struct field comments from defs.
func AnnotatePseudocodeOffsets(code string, defs []StructDef) string {
	annotated, _ := AnnotatePseudocodeOffsetsDetailed(code, defs)
	return annotated
}

// AnnotatePseudocodeOffsetsDetailed annotates offset expressions in pseudocode
// in a single pass and also returns the deduplicated list of struct names that
// matched at least one offset expression.
func AnnotatePseudocodeOffsetsDetailed(code string, defs []StructDef) (string, []string) {
	if strings.TrimSpace(code) == "" || len(defs) == 0 {
		return code, nil
	}

	type offsetEntry struct {
		structName string
		label      string
	}
	byOffset := make(map[int][]offsetEntry)
	seenLabel := make(map[int]map[string]bool)
	for _, def := range defs {
		sname := strings.TrimSpace(def.Name)
		if sname == "" {
			sname = def.ID
		}
		for _, f := range def.Fields {
			if f.Offset < 0 {
				continue
			}
			fname := strings.TrimSpace(f.Name)
			if fname == "" {
				fname = fmt.Sprintf("field_%x", f.Offset)
			}
			label := fmt.Sprintf("%s.%s (%s)", sname, fname, f.Type)
			if seenLabel[f.Offset] == nil {
				seenLabel[f.Offset] = make(map[string]bool)
			}
			if !seenLabel[f.Offset][label] {
				seenLabel[f.Offset][label] = true
				byOffset[f.Offset] = append(byOffset[f.Offset], offsetEntry{
					structName: sname,
					label:      label,
				})
			}
		}
	}
	if len(byOffset) == 0 {
		return code, nil
	}

	matchedSet := make(map[string]bool)
	var matchedStructs []string
	lines := strings.Split(code, "\n")
	for i, line := range lines {
		// Skip lines that already carry a struct annotation comment.
		if strings.Contains(line, "/* ") && strings.Contains(line, " */") {
			continue
		}
		lines[i] = offsetExprRe.ReplaceAllStringFunc(line, func(match string) string {
			trimmed := strings.TrimSuffix(match, "]")
			numStr := hexOrDecRe.FindString(trimmed)
			if numStr == "" {
				return match
			}
			off, err := strconv.ParseInt(numStr, 0, 64)
			if err != nil || off < 0 {
				return match
			}
			entries := byOffset[int(off)]
			if len(entries) == 0 {
				return match
			}
			labels := make([]string, len(entries))
			for idx, e := range entries {
				labels[idx] = e.label
				if e.structName != "" && !matchedSet[e.structName] {
					matchedSet[e.structName] = true
					matchedStructs = append(matchedStructs, e.structName)
				}
			}
			return fmt.Sprintf("%s /* %s */", match, strings.Join(labels, " | "))
		})
	}
	return strings.Join(lines, "\n"), matchedStructs
}

func nonNegativeSortedStructFields(in []StructField) []StructField {
	cp := make([]StructField, 0, len(in))
	for _, f := range in {
		if f.Offset < 0 {
			continue
		}
		cp = append(cp, f)
	}
	sort.SliceStable(cp, func(i, j int) bool { return cp[i].Offset < cp[j].Offset })
	return cp
}

func sortedStructFields(in []StructField) []StructField {
	cp := make([]StructField, len(in))
	copy(cp, in)
	sort.SliceStable(cp, func(i, j int) bool { return cp[i].Offset < cp[j].Offset })
	return cp
}

func sanitizeCIdent(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	var b strings.Builder
	for i, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if i == 0 && r >= '0' && r <= '9' {
			b.WriteByte('_')
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return true
	}
	printable := 0
	total := 0
	for _, r := range string(b) {
		total++
		if unicode.IsPrint(r) || r == '\t' || r == '\n' || r == '\r' {
			printable++
		}
	}
	return total > 0 && float64(printable)/float64(total) >= 0.85
}

func asciiPreview(b []byte, max int) string {
	if len(b) == 0 {
		return `""`
	}
	n := len(b)
	if n > max {
		n = max
	}
	var sb strings.Builder
	sb.WriteByte('"')
	for i := 0; i < n; i++ {
		if b[i] >= 0x20 && b[i] < 0x7f {
			sb.WriteByte(b[i])
		} else {
			sb.WriteByte('.')
		}
	}
	if len(b) > max {
		sb.WriteString("...")
	}
	sb.WriteByte('"')
	return sb.String()
}

func appendWarning(prev, next string) string {
	if prev == "" {
		return next
	}
	return prev + "; " + next
}
