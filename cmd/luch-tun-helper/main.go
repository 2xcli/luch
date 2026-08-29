package main

import (
	"os"

	"luch/internal/tunhelper"
)

func main() {
	os.Exit(tunhelper.Run())
}
