package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode"
)

// loadRuntimeEnv 在读取正式配置前加载本地环境文件。
// 优先级：真实环境变量（systemd / shell / Docker）> EPAY_ENV_FILE > 当前目录 env.txt > 当前目录 .env >
// 可执行文件所在目录 env.txt > 可执行文件所在目录 .env。
// 返回实际加载的文件路径；没有找到任何文件时返回空字符串。
func loadRuntimeEnv() (string, error) {
	if explicit := strings.TrimSpace(os.Getenv("EPAY_ENV_FILE")); explicit != "" {
		if err := loadEnvFile(explicit); err != nil {
			return explicit, err
		}
		return explicit, nil
	}
	candidates := []string{"env.txt", ".env"}
	if exe, err := os.Executable(); err == nil && exe != "" {
		dir := filepath.Dir(exe)
		candidates = append(candidates, filepath.Join(dir, "env.txt"), filepath.Join(dir, ".env"))
	}
	seen := make(map[string]bool, len(candidates))
	for _, path := range candidates {
		cleaned := filepath.Clean(path)
		if seen[cleaned] {
			continue
		}
		seen[cleaned] = true
		info, err := os.Stat(cleaned)
		if err != nil || info.IsDir() {
			continue
		}
		if err := loadEnvFile(cleaned); err != nil {
			return cleaned, err
		}
		return cleaned, nil
	}
	return "", nil
}

// loadEnvFile 读取简单的 KEY=VALUE 环境文件；已存在的环境变量不会被覆盖。
func loadEnvFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("打开 %s 失败: %w", path, err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return fmt.Errorf("%s 第 %d 行缺少 '='", path, lineNo)
		}
		key = strings.TrimSpace(key)
		if key == "" || !validEnvKey(key) {
			return fmt.Errorf("%s 第 %d 行环境变量名无效: %q", path, lineNo, key)
		}
		value = strings.TrimSpace(value)
		if len(value) >= 2 {
			if (value[0] == '"' && value[len(value)-1] == '"') ||
				(value[0] == '\'' && value[len(value)-1] == '\'') {
				value = value[1 : len(value)-1]
			}
		}
		if _, exists := os.LookupEnv(key); exists {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return fmt.Errorf("%s 第 %d 行设置 %s 失败: %w", path, lineNo, key, err)
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("读取 %s 失败: %w", path, err)
	}
	return nil
}

func validEnvKey(key string) bool {
	for i, r := range key {
		if r == '_' || (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') {
			continue
		}
		if i > 0 && r >= '0' && r <= '9' {
			continue
		}
		if !unicode.IsLetter(r) && r != '_' {
			return false
		}
		if r > unicode.MaxASCII {
			return false
		}
	}
	return key != ""
}
