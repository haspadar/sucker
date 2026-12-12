package main

import (
	"os"

	"github.com/haspadar/hobot/internal/hobot"
)

func main() {
	os.Exit(hobot.Run(os.Args[1:]))
}
