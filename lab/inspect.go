// Read Android manifest declarations and DEX method references in a disposable guest.
package main

import (
	"archive/zip"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"unicode/utf16"
)

type Feature struct {
	Token string
	Group string
}
type Stats struct {
	Features []int `json:"features"`
	Dex      int   `json:"dex"`
	Methods  int   `json:"methods"`
	Entries  int   `json:"entries"`
}

var le = binary.LittleEndian

func check(ok bool) {
	if !ok {
		panic("invalid archive or Android data")
	}
}
func u16(b []byte, i int) int { return int(le.Uint16(b[i : i+2])) }
func u32(b []byte, i int) int { return int(le.Uint32(b[i : i+4])) }
func len8(b []byte, p int) (int, int) {
	v := int(b[p])
	if v&128 != 0 {
		return (v&127)<<8 | int(b[p+1]), p + 2
	}
	return v, p + 1
}
func pool(c []byte) []string {
	n := u32(c, 8)
	check(n <= 100000 && u16(c, 2) >= 28)
	utf := u32(c, 16)&256 != 0
	start := u32(c, 20)
	vals := make([]string, n)
	for i := range vals {
		p := start + u32(c, u16(c, 2)+4*i)
		if utf {
			_, p = len8(c, p)
			n, q := len8(c, p)
			vals[i] = string(c[q : q+n])
		} else {
			n := u16(c, p)
			p += 2
			if n&32768 != 0 {
				n = (n&32767)<<16 | u16(c, p)
				p += 2
			}
			check(n <= len(c[p:])/2)
			arr := make([]uint16, n)
			for j := range arr {
				arr[j] = uint16(u16(c, p+j*2))
			}
			vals[i] = string(utf16.Decode(arr))
		}
	}
	return vals
}
func manifest(b []byte, hits map[string]bool) {
	check(u16(b, 0) == 3 && u32(b, 4) == len(b))
	var s []string
	root := false
	for p := u16(b, 2); p < len(b); {
		size := u32(b, p+4)
		check(size >= 8 && size <= len(b)-p)
		c := b[p : p+size]
		p += size
		switch u16(c, 0) {
		case 1:
			s = pool(c)
		case 0x102:
			ext := u16(c, 2)
			tag := s[u32(c, ext+4)]
			if tag == "manifest" {
				root = true
			}
			if tag != "uses-permission" && tag != "uses-permission-sdk-23" {
				continue
			}
			pos, step, n := ext+u16(c, ext+8), u16(c, ext+10), u16(c, ext+12)
			check(step >= 20)
			for i := 0; i < n; i++ {
				a := pos + i*step
				ns := u32(c, a)
				if ns == 0xffffffff || s[ns] != "http://schemas.android.com/apk/res/android" || s[u32(c, a+4)] != "name" {
					continue
				}
				if c[a+15] == 3 {
					hits["RequestedPermissionList:"+s[u32(c, a+16)]] = true
				}
			}
		}
	}
	check(root)
}
func readDex(b []byte, hits map[string]bool) int {
	check(len(b) >= 112 && string(b[:4]) == "dex\n")
	n, off := u32(b, 56), u32(b, 60)
	t, to := u32(b, 64), u32(b, 68)
	m, mo := u32(b, 88), u32(b, 92)
	check(n <= 400000 && off+4*n <= len(b) && to+4*t <= len(b) && mo+8*m <= len(b) && m <= 65536)
	get := func(i int) string {
		check(i < n)
		p := u32(b, off+4*i)
		for k := 0; ; k++ {
			check(k < 5)
			v := b[p]
			p++
			if v&128 == 0 {
				break
			}
		}
		end := p
		for end < len(b) && end-p < 1024 && b[end] != 0 {
			end++
		}
		if end == len(b) || end-p == 1024 {
			return ""
		}
		return string(b[p:end])
	}
	for i := 0; i < m; i++ {
		j := mo + i*8
		idx := u16(b, j)
		check(idx < t)
		cls := get(u32(b, to+idx*4))
		if strings.HasPrefix(cls, "L") && strings.HasSuffix(cls, ";") {
			hits["SuspiciousApiList:"+strings.TrimSuffix(cls, ";")+"."+get(u32(b, j+4))] = true
		}
	}
	return m
}
func run() {
	raw, err := os.ReadFile("/spec.json")
	check(err == nil)
	var spec struct{ Features []Feature }
	check(json.Unmarshal(raw, &spec) == nil)
	z, err := zip.OpenReader("/input.apk")
	check(err == nil)
	defer z.Close()
	check(len(z.File) <= 4096)
	stats := Stats{Features: make([]int, len(spec.Features)), Entries: len(z.File)}
	hits := map[string]bool{}
	seen := map[string]bool{}
	found := false
	var total uint64
	for _, f := range z.File {
		n := f.Name
		check(!seen[n] && !strings.HasPrefix(n, "/") && !strings.Contains(n, "\\") && path.Clean(n) == strings.TrimSuffix(n, "/") && n != ".." && !strings.HasPrefix(n, "../") && f.Flags&1 == 0 && f.Mode()&os.ModeSymlink == 0)
		seen[n] = true
		check(f.UncompressedSize64 <= 64<<20 && f.UncompressedSize64 <= 300*(1+f.CompressedSize64))
		total += f.UncompressedSize64
		check(total <= 128<<20)
		if n != "AndroidManifest.xml" && !(path.Base(n) == n && strings.HasSuffix(n, ".dex")) {
			continue
		}
		stream, e := f.Open()
		check(e == nil)
		b, e := io.ReadAll(io.LimitReader(stream, 32<<20+1))
		stream.Close()
		check(e == nil && len(b) <= 32<<20)
		if n == "AndroidManifest.xml" {
			manifest(b, hits)
			found = true
		} else {
			stats.Methods += readDex(b, hits)
			stats.Dex++
		}
	}
	check(found)
	for i, f := range spec.Features {
		if hits[f.Group+":"+f.Token] {
			stats.Features[i] = 1
		}
	}
	result, _ := json.Marshal(stats)
	fmt.Println("FC_RESULT", string(result))
}
func main() {
	defer func() {
		if recover() != nil {
			fmt.Println("FC_REJECT invalid-or-outside-budget")
			os.Exit(2)
		}
	}()
	run()
}
