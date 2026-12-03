  /run/gosung-phase2b2c3/gosung2b2c1-@ROLE@.sock rw,
  unix (accept,send,receive) type=seqpacket peer=(label=gosung2b2c3-supervisor),
  # A gate-created socketpair has the gate's socket label at both ends.
  unix (connect,send,receive) type=seqpacket addr=none peer=(addr=none,label=gosung2b2c3-@ROLE@),
