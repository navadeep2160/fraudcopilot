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
	"regexp"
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

var widths = [...]int{1, 1, 2, 3, 1, 2, 3, 1, 2, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 3, 2, 2, 3, 5, 2, 2, 3, 2, 1, 1, 2, 2, 1, 2, 2, 3, 3, 3, 1, 1, 2, 3, 3, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 3, 3, 3, 3, 0, 3, 3, 3, 3, 3, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4, 4, 3, 3, 2, 2}
var printable = regexp.MustCompile(`^L[A-Za-z0-9_$/]+;->[A-Za-z0-9_$<>]+$`)

// Offsets in exported sites use bytes relative to the method's instruction array.
// The projection contains up to 24 standard invoke sites across all root DEXes.
type Site struct {
	Dex       int    `json:"dex"`
	Method    int    `json:"method"`
	Offset    int    `json:"offset"`
	Size      int    `json:"size"`
	Operation int    `json:"operation"`
	Target    string `json:"target"`
	Registers []int  `json:"registers"`
}

// Instruction-level normal control flow for complete, small methods without exception tables.
func normalFlow(code []byte) [][]int {
	if len(code) > 512 {
		return nil
	}
	nodes := [][]int{}
	starts := map[int]bool{}
	for pc := 0; pc < len(code); {
		if pc+2 > len(code) || len(nodes) >= 64 {
			return nil
		}
		op := int(code[pc])
		w := widths[op] * 2
		if w == 0 || pc+w > len(code) || (op == 0 && code[pc+1] != 0) || op == 0x2b || op == 0x2c || op == 0x26 {
			return nil
		}
		end := pc + w
		node := []int{pc}
		switch {
		case (op >= 0x0e && op <= 0x11) || op == 0x27:
		case op == 0x28:
			node = append(node, pc+2*int(int8(code[pc+1])))
		case op == 0x29:
			node = append(node, pc+2*int(int16(u16(code, pc+2))))
		case op == 0x2a:
			node = append(node, pc+2*int(int32(u32(code, pc+2))))
		case op >= 0x32 && op <= 0x3d:
			node = append(node, end, pc+2*int(int16(u16(code, pc+2))))
		default:
			node = append(node, end)
		}
		nodes = append(nodes, node)
		starts[pc] = true
		pc = end
	}
	for _, node := range nodes {
		for _, target := range node[1:] {
			if !starts[target] {
				return nil
			}
		}
	}
	return nodes
}

func invokeRegisters(b []byte, pos, op, limit int) []int {
	regs := []int{}
	if op >= 0x74 {
		count, first := int(b[pos+1]), u16(b, pos+4)
		for i := 0; i < count; i++ {
			regs = append(regs, first+i)
		}
	} else {
		count := int(b[pos+1] >> 4)
		check(count <= 5)
		list := []int{int(b[pos+4] & 15), int(b[pos+4] >> 4), int(b[pos+5] & 15), int(b[pos+5] >> 4), int(b[pos+1] & 15)}
		regs = append(regs, list[:count]...)
	}
	for _, r := range regs {
		check(r < limit)
	}
	return regs
}

func uleb(b []byte, pos *int) int {
	var result int
	for shift := 0; shift <= 28; shift += 7 {
		v := int(b[*pos])
		*pos++
		result |= (v & 127) << shift
		if v < 128 {
			return result
		}
	}
	panic("invalid DEX integer")
}
func invokeSites(b []byte, index int, names []string, sites *[]Site) {
	n, start := u32(b, 96), u32(b, 100)
	check(n <= 65536 && start+32*n <= len(b))
	for cl := 0; cl < n && len(*sites) < 24; cl++ {
		p := u32(b, start+cl*32+24)
		if p == 0 {
			continue
		}
		fields1, fields2 := uleb(b, &p), uleb(b, &p)
		direct, virtual := uleb(b, &p), uleb(b, &p)
		check(fields1+fields2 <= 131072 && direct+virtual <= len(names))
		for f := 0; f < fields1+fields2; f++ {
			uleb(b, &p)
			uleb(b, &p)
		}
		for _, count := range []int{direct, virtual} {
			method := 0
			for k := 0; k < count && len(*sites) < 24; k++ {
				method += uleb(b, &p)
				uleb(b, &p)
				at := uleb(b, &p)
				check(method < len(names))
				if at == 0 {
					continue
				}
				size := u32(b, at+12)
				code := at + 16
				check(size <= (len(b)-code)/2)
				siteStart := len(*sites)
				for pc := 0; pc < size && len(*sites) < 24; {
					pos := code + pc*2
					op := int(b[pos])
					width := widths[op]
					// Stop at non-code data or an unrecognised instruction.
					if width == 0 || (op == 0 && b[pos+1] != 0) {
						break
					}
					check(pc+width <= size)
					if (op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78) {
						target := u16(b, pos+2)
						check(target < len(names))
						if name := names[target]; name != "" {
							*sites = append(*sites, Site{index, method, pc * 2, size * 2, op, name, invokeRegisters(b, pos, op, u16(b, at))})
						}
					}
					pc += width
				}
				if len(*sites) > siteStart && u16(b, at+6) == 0 {
					if nodes := normalFlow(b[code : code+size*2]); len(nodes) > 0 {
						wire, _ := json.Marshal(map[string]any{"dex": index, "method": method, "nodes": nodes})
						fmt.Println("FC_FLOW", string(wire))
					}
				}
			}
			if len(*sites) >= 24 {
				return
			}
		}
	}
}

func readDex(b []byte, hits map[string]bool, index int, sites *[]Site) int {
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
	names := make([]string, m)
	for i := 0; i < m; i++ {
		j := mo + i*8
		idx := u16(b, j)
		check(idx < t)
		cls := get(u32(b, to+idx*4))
		if strings.HasPrefix(cls, "L") && strings.HasSuffix(cls, ";") {
			name := get(u32(b, j+4))
			hits["SuspiciousApiList:"+strings.TrimSuffix(cls, ";")+"."+name] = true
			target := cls + "->" + name
			if len(target) <= 128 && printable.MatchString(target) {
				names[i] = target
			}
		}
	}
	invokeSites(b, index, names, sites)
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
	sites := []Site{}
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
			stats.Methods += readDex(b, hits, stats.Dex, &sites)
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
	for _, site := range sites {
		line, _ := json.Marshal(site)
		fmt.Println("FC_SITE", string(line))
	}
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
