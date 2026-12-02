package main

import (
	"bufio"
	"encoding/json"
	"os"
	"sort"
	"strconv"
	"strings"
)

func main() {
	ports := make(map[int]struct{})
	for _, path := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		collectListeners(path, ports)
	}
	result := make([]int, 0, len(ports))
	for port := range ports {
		result = append(result, port)
	}
	sort.Ints(result)
	_ = json.NewEncoder(os.Stdout).Encode(result)
}

func collectListeners(path string, ports map[int]struct{}) {
	file, err := os.Open(path)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	if scanner.Scan() {
		// Skip the kernel table header.
	}
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 || fields[3] != "0A" {
			continue
		}
		local := strings.SplitN(fields[1], ":", 2)
		if len(local) != 2 || isIPv4Loopback(local[0]) {
			continue
		}
		value, err := strconv.ParseUint(local[1], 16, 16)
		if err == nil && value > 0 {
			ports[int(value)] = struct{}{}
		}
	}
}

func isIPv4Loopback(address string) bool {
	// /proc/net/tcp stores IPv4 octets in little-endian order.
	return len(address) == 8 && strings.HasSuffix(strings.ToUpper(address), "7F")
}
