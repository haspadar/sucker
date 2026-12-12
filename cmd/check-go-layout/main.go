package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"strings"
)

func main() {
	if err := check(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func check() error {
	files, err := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard", "--deduplicate", "-z", "--", "*.go").Output()
	if err != nil {
		return fmt.Errorf("не удалось получить список Go-файлов: %w", err)
	}
	for path := range strings.SplitSeq(string(files), "\x00") {
		if path == "" {
			continue
		}
		if err := checkFile(path); err != nil {
			return err
		}
	}
	return nil
}

func checkFile(path string) error {
	if _, err := os.Stat(path); os.IsNotExist(err) {
		// A tracked file can be deleted in the worktree.
		return nil
	} else if err != nil {
		return err
	}

	parts := strings.Split(path, "/")
	var wantMain bool
	switch {
	case path == "cmd/hobot/main.go", path == "cmd/check-go-layout/main.go":
		wantMain = true
	case len(parts) == 3 && parts[0] == "examples":
		wantMain = true
	case len(parts) >= 3 && parts[0] == "internal":
		wantMain = false
	default:
		return fmt.Errorf("неверное расположение Go-файла %s. Используйте cmd/<command>/main.go, пакет в internal/ или исполняемый пример в examples/<recipe>/", path)
	}

	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.PackageClauseOnly)
	if err != nil {
		return err
	}
	if (file.Name.Name == "main") != wantMain {
		return fmt.Errorf("неверный пакет %s в %s. package main используется в cmd/ и исполняемых примерах", file.Name.Name, path)
	}
	return nil
}
