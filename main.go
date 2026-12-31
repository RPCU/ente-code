package main

import (
	"os"

	"github.com/RPCU/ente-code/cmd"
)

func main() {
	os.Exit(cmd.Execute(os.Args[1:]))
}
