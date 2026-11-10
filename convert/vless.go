package convert

// sing-box values: "", "xudp", "packetaddr" default value: nil, ==> "xudp"
// clash    values: "", "xudp", "packetaddr" default value: "", ==> off
func VLESSPacketEncoding(v string) *string {
	if v == "" {
		return nil // Force to default value
	}
	return &v
}
