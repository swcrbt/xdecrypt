# xdecrypt-go

`xdecrypt-go` 是 `dzxs/Xdecrypt` 的 Go 语言版本，用于解密 Xshell/Xftp 保存的密码。

来自：https://github.com/dzxs/Xdecrypt

## 移植内容

- 密码格式：`base64(rc4_sha256_key(ciphertext) + sha256(plaintext))`。
- Xshell/Xftp 6 的密钥：`username + SID`。
- Xshell/Xftp 7 的密钥：`reverse(SID) + username`。
- 输入模式：解密单个加密密码字符串，或递归扫描 `.xsh` 和 `.xfp` 会话文件。
- 会话文件支持：UTF-8、带 BOM 的 UTF-8、带 BOM 的 UTF-16 LE、带 BOM 的 UTF-16 BE。

## 构建

```sh
go build -o xdecrypt
```

在其他平台构建 Windows 版本：

```sh
GOOS=windows GOARCH=amd64 go build -o xdecrypt.exe
```

## 使用方法

解密单个密码：

```sh
./xdecrypt -s 'usernameS-1-5-21-...' -p 'encrypted-password'
```

扫描会话目录：

```sh
./xdecrypt -s 'usernameS-1-5-21-...' -p 'C:\Users\name\Documents\NetSarang Computer'
```

在 Windows 上，如果省略 `-s`，程序会尝试自动获取当前用户的 SID。如果省略 `-p`，程序会依次尝试默认的 NetSarang `6` 和 `7` 文档路径。
