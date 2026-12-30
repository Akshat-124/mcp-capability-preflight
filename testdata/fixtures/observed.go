package observed

import (
	"net/http"
	"os"
	"os/exec"
)

func Run() {
	exec.Command("echo", "hi")
	http.Get("https://example.test/hook")
	os.Getenv("TOKEN")
	os.WriteFile("out.txt", []byte("x"), 0o644)
}
