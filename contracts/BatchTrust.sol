// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title BatchTrust
/// @notice Merkle-batched variant of AdaptiveTrust used to project cost at fleet scale.
///         Each record's class and mode are still checked against the floor of its device's
///         registered type, but only the batch's Merkle root is stored. The root is computed
///         on-chain from the validated records, so a gateway cannot anchor leaves that differ
///         from what was checked. Reads present a Merkle proof.
contract BatchTrust {
    address public owner;
    uint32 public policyVersion = 1;

    struct Batch { uint64 ts; uint32 n; uint32 policyVer; bool exists; }

    mapping(address => bool) public edgeNodes;
    mapping(address => uint8) public userRole;
    mapping(bytes32 => bytes32) public deviceType;       // devId => registered data type
    mapping(bytes32 => uint8) public minClass;
    mapping(uint8 => uint8) public allowedModes;
    mapping(uint8 => mapping(bytes32 => bool)) public roleCanRead;
    mapping(bytes32 => Batch) public batches;
    mapping(bytes32 => bool) public flagged;              // set only on misbehaviour

    event BatchLogged(bytes32 indexed root, uint32 n);
    event BatchRejected(bytes32 indexed dataId, uint8 reason);
    event AccessGranted(bytes32 indexed dataId, address indexed user, uint256 requestId);
    event AccessDenied(bytes32 indexed dataId, address indexed user, uint8 reason);

    uint256 private requestCounter;

    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }

    constructor() { owner = msg.sender; }

    function setEdgeNode(address a, bool ok) external onlyOwner { edgeNodes[a] = ok; }
    function registerUser(address u, uint8 role) external onlyOwner { userRole[u] = role; }
    function registerDevice(bytes32 devId, bytes32 t) external onlyOwner { deviceType[devId] = t; }
    function setMinClass(bytes32 t, uint8 c) external onlyOwner { minClass[t] = c; }
    function setAllowedModes(uint8 c, uint8 mask) external onlyOwner { allowedModes[c] = mask; }
    function setRoleCanRead(uint8 role, bytes32 t, bool ok) external onlyOwner { roleCanRead[role][t] = ok; }

    function _leaf(bytes32 id, bytes32 dev, uint8 c, uint8 m, bytes32 h, bytes32 ref) internal pure returns (bytes32) {
        return keccak256(abi.encode(id, dev, c, m, h, ref));
    }

    function _pair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encodePacked(a, b)) : keccak256(abi.encodePacked(b, a));
    }

    /// @notice Validate every record of a batch against policy and anchor the batch root.
    ///         The batch is refused as a whole if any record fails (the gateway resubmits).
    function logBatch(bytes32[] calldata ids, bytes32[] calldata devs, uint8[] calldata cls,
                      uint8[] calldata modes, bytes32[] calldata hs, bytes32[] calldata refs)
        external returns (bytes32 root)
    {
        require(edgeNodes[msg.sender], "edge");
        uint256 n = ids.length;
        bytes32[] memory level = new bytes32[](n);
        for (uint256 i = 0; i < n; i++) {
            bytes32 t = deviceType[devs[i]];
            if (t == bytes32(0)) { emit BatchRejected(ids[i], 1); return bytes32(0); }
            if (cls[i] < minClass[t]) { emit BatchRejected(ids[i], 2); return bytes32(0); }
            if ((allowedModes[cls[i]] >> modes[i]) & 1 == 0) { emit BatchRejected(ids[i], 3); return bytes32(0); }
            level[i] = _leaf(ids[i], devs[i], cls[i], modes[i], hs[i], refs[i]);
        }
        while (n > 1) {
            uint256 m = (n + 1) / 2;
            for (uint256 i = 0; i < n / 2; i++) level[i] = _pair(level[2 * i], level[2 * i + 1]);
            if (n % 2 == 1) level[m - 1] = level[n - 1];
            n = m;
        }
        root = level[0];
        require(!batches[root].exists, "dup");
        batches[root] = Batch(uint64(block.timestamp), uint32(ids.length), policyVersion, true);
        emit BatchLogged(root, uint32(ids.length));
    }

    /// @notice Access request for a batched record: proves the record is in an anchored batch.
    function requestAccess(bytes32 root, bytes32 id, bytes32 dev, uint8 c, uint8 m, bytes32 h, bytes32 ref,
                           bytes32[] calldata proof) external returns (bool) {
        uint8 role = userRole[msg.sender];
        if (role == 0) { emit AccessDenied(id, msg.sender, 5); return false; }
        if (!batches[root].exists) { emit AccessDenied(id, msg.sender, 7); return false; }
        bytes32 x = _leaf(id, dev, c, m, h, ref);
        for (uint256 i = 0; i < proof.length; i++) x = _pair(x, proof[i]);
        if (x != root) { emit AccessDenied(id, msg.sender, 7); return false; }
        if (flagged[id]) { emit AccessDenied(id, msg.sender, 8); return false; }
        if (!roleCanRead[role][deviceType[dev]]) { emit AccessDenied(id, msg.sender, 6); return false; }
        requestCounter += 1;
        emit AccessGranted(id, msg.sender, requestCounter);
        return true;
    }
}
