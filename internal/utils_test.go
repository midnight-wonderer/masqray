package internal

import (
	"reflect"
	"testing"
)

func TestParsePortMappings(t *testing.T) {
	tests := []struct {
		name         string
		spec         string
		defaultBinds []string
		want         []PortMapping
		wantErr      bool
	}{
		{
			name: "ipv6 bind and remote",
			spec: "[::1]:8080:[2001:db8::1]:8443",
			want: []PortMapping{{
				BindAddress: "::1",
				LocalPort:   8080,
				RemoteIP:    "2001:db8::1",
				RemotePort:  8443,
			}},
		},
		{
			name:         "three parts expands default binds",
			spec:         "8080:[::1]:80",
			defaultBinds: []string{"100.96.0.3", "fd01::1"},
			want: []PortMapping{
				{BindAddress: "100.96.0.3", LocalPort: 8080, RemoteIP: "::1", RemotePort: 80},
				{BindAddress: "fd01::1", LocalPort: 8080, RemoteIP: "::1", RemotePort: 80},
			},
		},
		{
			name: "wildcard bind",
			spec: "*:8080:127.0.0.1:80",
			want: []PortMapping{{
				BindAddress: "0.0.0.0",
				LocalPort:   8080,
				RemoteIP:    "127.0.0.1",
				RemotePort:  80,
			}},
		},
		{name: "unclosed bracket", spec: "[::1:8080:127.0.0.1:80", wantErr: true},
		{name: "empty brackets", spec: "[]:8080:127.0.0.1:80", wantErr: true},
		{name: "empty bind address", spec: ":8080:127.0.0.1:80", wantErr: true},
		{name: "bracketed port", spec: "127.0.0.1:[8080]:127.0.0.1:80", wantErr: true},
		{name: "signed port", spec: "127.0.0.1:+8080:127.0.0.1:80", wantErr: true},
		{name: "trailing colon after bracket", spec: "127.0.0.1:8080:[::1]:", wantErr: true},
		{name: "unbracketed ipv6", spec: "::1:8080:127.0.0.1:80", wantErr: true},
		{name: "port zero", spec: "127.0.0.1:0:127.0.0.1:80", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParsePortMappings(tc.spec, tc.defaultBinds...)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ParsePortMappings(%q) error = %v, wantErr %v", tc.spec, err, tc.wantErr)
			}
			if !tc.wantErr && !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParsePortMappings(%q) = %+v, want %+v", tc.spec, got, tc.want)
			}
		})
	}
}
