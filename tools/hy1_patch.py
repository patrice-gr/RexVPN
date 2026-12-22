"""UDP Custom: the server reads HTTP Custom's login format ([u16 user len][u16 pass len][user][pass]).
Make the Hysteria v1 client send it when HY1_EPRO_AUTH=1."""
import sys
p = sys.argv[1]; s = open(p).read()
o = """	err = struc.Pack(stream, &clientHello{
		Rate: maxRate{
			SendBPS: c.sendBPS,
			RecvBPS: c.recvBPS,
		},
		Auth: c.auth,
	})
	if err != nil {
		return false, "", err
	}"""
n = """	if os.Getenv("HY1_EPRO_AUTH") == "1" {
		err = struc.Pack(stream, &maxRate{SendBPS: c.sendBPS, RecvBPS: c.recvBPS})
		if err != nil {
			return false, "", err
		}
		u, pw := c.auth, []byte{}
		if i := bytes.IndexByte(c.auth, ':'); i >= 0 {
			u, pw = c.auth[:i], c.auth[i+1:]
		}
		hdr := make([]byte, 4)
		binary.BigEndian.PutUint16(hdr[0:2], uint16(len(u)))
		binary.BigEndian.PutUint16(hdr[2:4], uint16(len(pw)))
		buf := append(append(hdr, u...), pw...)
		if _, err = stream.Write(buf); err != nil {
			return false, "", err
		}
	} else {
		err = struc.Pack(stream, &clientHello{
			Rate: maxRate{
				SendBPS: c.sendBPS,
				RecvBPS: c.recvBPS,
			},
			Auth: c.auth,
		})
		if err != nil {
			return false, "", err
		}
	}"""
if s.count(o) != 1 or '\t"bytes"\n' not in s:
    sys.exit("patch: code not found")
s = s.replace(o, n).replace('\t"bytes"\n', '\t"bytes"\n\t"encoding/binary"\n\t"os"\n', 1)
open(p, 'w').write(s)
print("patched", p)
