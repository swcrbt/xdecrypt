package main

import (
	"bytes"
	"crypto/rc4"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"
)

func main() {
	var sid string
	var passwordOrPath string

	flag.StringVar(&sid, "s", "", "`username`+`sid`, use `whoami /user` on Windows")
	flag.StringVar(&sid, "sid", "", "`username`+`sid`, use `whoami /user` on Windows")
	flag.StringVar(&passwordOrPath, "p", "", "encrypted password or sessions path")
	flag.StringVar(&passwordOrPath, "password", "", "encrypted password or sessions path")
	flag.Parse()

	configPath := ""
	if passwordOrPath == "" {
		// 与 Python 版保持一致：未传入密文或路径时，先查找
		// NetSarang v6 默认目录，再查找 v7 默认目录。
		var err error
		configPath, err = defaultConfigPath()
		if err != nil {
			exitf("Error: %v", err)
		}
		passwordOrPath = configPath
	}

	if sid == "" {
		var err error
		sidPath := configPath
		if sidPath == "" {
			sidPath = passwordOrPath
		}
		// Xshell/Xftp 6 和 7 的 key 派生规则不同，自动生成 SID key
		// 时用当前路径判断版本。
		sid, err = defaultSID(sidPath)
		if err != nil {
			exitf("Error: %v", err)
		}
	}

	info, err := os.Stat(passwordOrPath)
	if err != nil || !info.IsDir() {
		plaintext, err := decryptString(sid, passwordOrPath)
		if err != nil {
			exitf("Error: %v", err)
		}
		fmt.Println(plaintext)
		return
	}

	if err := scanSessions(passwordOrPath, sid); err != nil {
		exitf("Error: %v", err)
	}
}

func defaultConfigPath() (string, error) {
	userProfile := os.Getenv("USERPROFILE")
	if userProfile == "" {
		return "", errors.New("USERPROFILE is empty; pass -p explicitly")
	}

	v6 := filepath.Join(userProfile, "Documents", "NetSarang Computer", "6")
	v7 := filepath.Join(userProfile, "Documents", "NetSarang Computer", "7")
	if dirExists(v6) {
		return v6, nil
	}
	if dirExists(v7) {
		return v7, nil
	}
	return "", errors.New("can't found valid session path")
}

func defaultSID(configPath string) (string, error) {
	userName, sid, err := currentWindowsUserSID()
	if err != nil {
		return "", err
	}

	// Xshell/Xftp 6 使用 username + SID；7 版本只反转 SID 字符串，
	// 然后把 username 放在末尾。
	key := userName + sid
	if isVersion7Path(configPath) {
		key = reverseASCII(sid) + userName
	}
	return key, nil
}

func decryptString(key, encrypted string) (string, error) {
	decoded, err := base64.StdEncoding.DecodeString(encrypted)
	if err != nil {
		return "", err
	}
	if len(decoded) < sha256.Size {
		return "", errors.New("ciphertext is shorter than SHA256 checksum")
	}

	// NetSarang 保存的是 RC4(plaintext) + SHA256(plaintext)，外层再做
	// Base64；RC4 key 来自 SHA256(username/SID key material)。
	keyHash := sha256.Sum256([]byte(key))
	cipher, err := rc4.NewCipher(keyHash[:])
	if err != nil {
		return "", err
	}

	body := decoded[:len(decoded)-sha256.Size]
	wantHash := decoded[len(decoded)-sha256.Size:]
	plaintext := make([]byte, len(body))
	cipher.XORKeyStream(plaintext, body)

	gotHash := sha256.Sum256(plaintext)
	if !bytes.Equal(gotHash[:], wantHash) {
		return "", errors.New("checksum mismatch; SID/key is probably incorrect")
	}
	return string(plaintext), nil
}

func scanSessions(root, sid string) error {
	return filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			// 单个路径读取失败不终止扫描，继续处理其他会话文件。
			fmt.Printf("%s\nError:%v\n", banner(path), walkErr)
			return nil
		}
		if d.IsDir() {
			return nil
		}

		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".xsh" && ext != ".xfp" {
			return nil
		}

		if err := printSession(path, ext, sid); err != nil {
			fmt.Printf("%s\nError:%v\n", banner(path), err)
		}
		return nil
	})
}

func printSession(path, ext, sid string) error {
	cfg, err := readINI(path)
	if err != nil {
		return err
	}

	// Xshell 的 .xsh 与 Xftp 的 .xfp 使用不同的 section 名称。
	var host, port, username, encrypted string
	if ext == ".xsh" {
		host = cfg.get("CONNECTION", "Host")
		port = cfg.get("CONNECTION", "Port")
		username = cfg.get("CONNECTION:AUTHENTICATION", "UserName")
		encrypted = cfg.get("CONNECTION:AUTHENTICATION", "Password")
	} else {
		host = cfg.get("Connection", "Host")
		port = cfg.get("Connection", "Port")
		username = cfg.get("Connection", "UserName")
		encrypted = cfg.get("Connection", "Password")
	}
	if encrypted == "" {
		return errors.New("password field is empty or missing")
	}

	password, err := decryptString(sid, encrypted)
	if err != nil {
		return err
	}
	fmt.Printf("%s\nHost:     %s:%s\nUsername: %s\nPassword: %s\n", banner(path), host, port, username, password)
	return nil
}

type iniFile map[string]map[string]string

func readINI(path string) (iniFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	text, err := decodeText(raw)
	if err != nil {
		return nil, err
	}

	cfg := iniFile{}
	section := ""
	for _, line := range strings.Split(text, "\n") {
		// 会话文件只需要简单 INI 解析：section 加 key=value。
		// 重复 key 保留最后一次出现的值，足够覆盖 NetSarang 会话文件。
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.Contains(line, "]") {
			section = strings.TrimSpace(line[1:strings.Index(line, "]")])
			if _, ok := cfg[section]; !ok {
				cfg[section] = map[string]string{}
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			continue
		}
		if _, ok := cfg[section]; !ok {
			cfg[section] = map[string]string{}
		}
		cfg[section][strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return cfg, nil
}

func (cfg iniFile) get(section, key string) string {
	values := cfg[section]
	if values == nil {
		return ""
	}
	if value, ok := values[key]; ok {
		return value
	}
	for k, value := range values {
		if strings.EqualFold(k, key) {
			return value
		}
	}
	return ""
}

func decodeText(raw []byte) (string, error) {
	// NetSarang 会话文件常见编码是 UTF-8 或带 BOM 的 UTF-16。
	switch {
	case bytes.HasPrefix(raw, []byte{0xff, 0xfe}):
		return decodeUTF16(raw[2:], false)
	case bytes.HasPrefix(raw, []byte{0xfe, 0xff}):
		return decodeUTF16(raw[2:], true)
	case bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}):
		return string(raw[3:]), nil
	default:
		return string(raw), nil
	}
}

func decodeUTF16(raw []byte, bigEndian bool) (string, error) {
	if len(raw)%2 != 0 {
		return "", errors.New("invalid UTF-16 byte length")
	}

	u16 := make([]uint16, 0, len(raw)/2)
	for i := 0; i < len(raw); i += 2 {
		if bigEndian {
			u16 = append(u16, uint16(raw[i])<<8|uint16(raw[i+1]))
		} else {
			u16 = append(u16, uint16(raw[i+1])<<8|uint16(raw[i]))
		}
	}
	return string(utf16.Decode(u16)), nil
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func isVersion7Path(path string) bool {
	// 同时兼容 Unix 下传入的 Windows 路径和 Windows 原生路径。
	for _, part := range strings.FieldsFunc(filepath.Clean(path), func(r rune) bool {
		return r == filepath.Separator || r == '/' || r == '\\'
	}) {
		if part == "7" {
			return true
		}
	}
	return false
}

func banner(path string) string {
	if len(path) >= 100 {
		return path
	}
	left := (100 - len(path)) / 2
	right := 100 - len(path) - left
	return strings.Repeat("=", left) + path + strings.Repeat("=", right)
}

func reverseASCII(s string) string {
	b := []byte(s)
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
	return string(b)
}

func exitf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
