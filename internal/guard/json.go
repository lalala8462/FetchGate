package guard

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Go 解码结构体时忽略字段大小写。同名键和大小写冲突会覆盖已有值，必须在解码前排除。
func validJSON(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	return uniqueKeys(d, 0) && d.Decode(new(any)) == io.EOF
}

func decodeJSON(raw []byte, dst any, strict bool) error {
	if !validJSON(raw) {
		return errors.New("invalid or ambiguous JSON")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if strict {
		d.DisallowUnknownFields()
	}
	return d.Decode(dst)
}

func uniqueKeys(d *json.Decoder, depth int) bool {
	tok, err := d.Token()
	if err != nil || depth > 128 {
		return false
	}
	open, ok := tok.(json.Delim)
	if !ok {
		return true
	}
	keys := map[string]bool{}
	for d.More() {
		if open == '{' {
			key, e := d.Token()
			s, ok := key.(string)
			lower := strings.ToLower(s)
			if e != nil || !ok || keys[lower] {
				return false
			}
			keys[lower] = true
		}
		if !uniqueKeys(d, depth+1) {
			return false
		}
	}
	_, err = d.Token()
	return err == nil
}
