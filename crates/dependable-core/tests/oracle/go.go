// Prints how golang.org/x/mod/semver orders generated versions. To regenerate, copy this
// file into an empty module as main.go, then: go get golang.org/x/mod && go run . > go.tsv
package main

import (
	"fmt"
	"math/rand"

	"golang.org/x/mod/semver"
)

func main() {
	r := rand.New(rand.NewSource(7))
	pick := func(from ...string) string { return from[r.Intn(len(from))] }
	number := func() string { return pick("0", "0", "1", "1", "2", "10", "11") }
	version := func() string {
		v := "v" + number()
		if r.Intn(12) > 0 {
			v += "." + number()
			if r.Intn(12) > 0 {
				v += "." + number()
				v += pick("", "", "", "-rc1", "-rc.1", "-rc.2", "-rc.10", "-alpha", "-0", "-pre",
					"-0.20200101000000-abcdef123456", "-0.20200102000000-abcdef123456",
					"-0.20191231235959-0123456789ab", "-rc1.0.20200101000000-abcdef123456",
					"-01", "-a..b", "-x-y")
				v += pick("", "", "", "+incompatible", "+build.5")
			}
		}
		return v
	}
	for i := 0; i < 12000; i++ {
		a, b := version(), version()
		order := map[int]string{-1: "<", 0: "=", 1: ">"}[semver.Compare(a, b)]
		if !semver.IsValid(a) || !semver.IsValid(b) {
			order = "?"
		}
		fmt.Printf("%s\t%s\t%s\n", a, order, b)
	}
}
