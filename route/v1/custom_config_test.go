package v1

import (
	"bytes"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestCustomConfigConcurrentReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "files_config.json")
	first := bytes.Repeat([]byte("a"), 65536)
	second := bytes.Repeat([]byte("b"), 65536)
	if err := writeCustomConfig(path, first); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, data := range [][]byte{first, second} {
		wg.Add(1)
		go func(data []byte) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				if err := writeCustomConfig(path, data); err != nil {
					t.Error(err)
					return
				}
			}
		}(data)
	}
	for i := 0; i < 50; i++ {
		data, err := os.ReadFile(path)
		if err != nil || (!bytes.Equal(data, first) && !bytes.Equal(data, second)) {
			t.Errorf("incomplete account configuration: %d bytes, %v", len(data), err)
			break
		}
	}
	wg.Wait()
}

func TestCustomConfigSeparateKeys(t *testing.T) {
	dir := t.TempDir()
	for key, data := range map[string]string{"widgets_config": "[]", "desktop": "{}", "files_config": `{"mode":"last"}`, "files_last_directory": `{"directory":"/DATA"}`} {
		if err := writeCustomConfig(filepath.Join(dir, key+".json"), []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeCustomConfig(filepath.Join(dir, "files_last_directory.json"), []byte(`{"directory":"/media/Pool"}`)); err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{"widgets_config": "[]", "desktop": "{}", "files_config": `{"mode":"last"}`, "files_last_directory": `{"directory":"/media/Pool"}`} {
		data, err := os.ReadFile(filepath.Join(dir, key+".json"))
		if err != nil || string(data) != want {
			t.Fatalf("%s: %q, %v", key, data, err)
		}
	}
}
