/// MITRE ATT&CK techniques an open port could serve. A tag says what an
/// attacker might do with the service, not that anyone has.
typedef Technique = ({String id, String name});

const _sniffing = (id: 'T1040', name: 'Network Sniffing');

const portTechniques = <int, Technique>{
  21: _sniffing,
  22: (id: 'T1021.004', name: 'Remote Services: SSH'),
  23: _sniffing,
  80: _sniffing,
  139: (id: 'T1021.002', name: 'SMB/Windows Admin Shares'),
  445: (id: 'T1021.002', name: 'SMB/Windows Admin Shares'),
  554: (id: 'T1125', name: 'Video Capture'),
  1883: _sniffing,
  3306: (id: 'T1213', name: 'Data from Information Repositories'),
  3389: (id: 'T1021.001', name: 'Remote Desktop Protocol'),
  5555: (id: 'T1021', name: 'Remote Services'),
  5900: (id: 'T1021.005', name: 'Remote Services: VNC'),
  8080: _sniffing,
};

const newDeviceTechnique = (id: 'T1200', name: 'Hardware Additions');
const evilTwinTechnique = (id: 'T1557.004', name: 'Evil Twin');
const tamperingTechnique = (id: 'T1557', name: 'Adversary-in-the-Middle');
