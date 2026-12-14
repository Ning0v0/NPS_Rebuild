package common

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

var (
	// Additional metadata / special-purpose ranges not always covered by net.IP.IsPrivate/IsLinkLocalUnicast.
	awsIPv6IMDSCIDR = mustParseCIDR("fd00:ec2::254/128")
	aliMetadataCIDR = mustParseCIDR("100.100.100.200/32")
)

func mustParseCIDR(s string) *net.IPNet {
	_, ipNet, err := net.ParseCIDR(s)
	if err != nil {
		panic(err)
	}
	return ipNet
}

func ipMatchesSpec(ip net.IP, spec string) bool {
	if ip == nil || strings.TrimSpace(spec) == "" {
		return false
	}
	for _, entry := range strings.Split(spec, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
				return true
			}
		} else if parsed := net.ParseIP(strings.Trim(entry, "[]")); parsed != nil && parsed.Equal(ip) {
			return true
		}
	}
	return false
}

func isDefaultBlockedLocalProxyIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		ip = ip4
	}
	if ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		// Block 0.0.0.0/8 explicitly (on Linux 0.0.0.0 routes to loopback).
		if ip4[0] == 0 {
			return true
		}
		if aliMetadataCIDR.Contains(ip4) {
			return true
		}
	} else if awsIPv6IMDSCIDR.Contains(ip) {
		return true
	}
	return false
}

// IsLocalProxyIPAllowed checks whether ip is permitted for server-side LocalProxy dialing.
// When allowSpec is non-empty, ip must match allowSpec and not match blockSpec.
// When allowSpec is empty, loopback, unspecified, link-local, multicast, cloud metadata, and blockSpec IPs are rejected.
func IsLocalProxyIPAllowed(ip net.IP, allowSpec, blockSpec string) bool {
	if ip == nil {
		return false
	}
	if ipMatchesSpec(ip, blockSpec) {
		return false
	}
	if strings.TrimSpace(allowSpec) != "" {
		return ipMatchesSpec(ip, allowSpec)
	}
	return !isDefaultBlockedLocalProxyIP(ip)
}

// DialLocalProxy validates target resolution against SSRF policies and dials the validated IP directly.
func DialLocalProxy(network, addr string, timeout time.Duration, allowSpec, blockSpec string) (net.Conn, error) {
	if network != CONN_TCP && network != CONN_UDP {
		network = CONN_TCP
	}
	formatted := FormatAddress(addr)
	host, port, err := net.SplitHostPort(formatted)
	if err != nil {
		return nil, fmt.Errorf("invalid local_proxy target %q: %w", addr, err)
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" {
		return nil, errors.New("empty local_proxy target host")
	}

	var ips []net.IP
	if parsed := net.ParseIP(host); parsed != nil {
		ips = []net.IP{parsed}
	} else {
		resolved, lookupErr := net.LookupIP(host)
		if lookupErr != nil || len(resolved) == 0 {
			return nil, fmt.Errorf("resolve local_proxy host %q: %w", host, lookupErr)
		}
		ips = resolved
	}

	var selectedIP net.IP
	for _, ip := range ips {
		if !IsLocalProxyIPAllowed(ip, allowSpec, blockSpec) {
			return nil, fmt.Errorf("local_proxy target IP %s is blocked by SSRF policy", ip.String())
		}
		if selectedIP == nil || (selectedIP.To4() == nil && ip.To4() != nil) {
			selectedIP = ip
		}
	}
	if selectedIP == nil {
		return nil, errors.New("no permitted IP resolved for local_proxy target")
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return net.DialTimeout(network, net.JoinHostPort(selectedIP.String(), port), timeout)
}
