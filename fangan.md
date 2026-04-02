一、符号说明
椭圆曲线参数：
曲线：secp256r1 (NIST P-256)
有限域 F_p，素数p
曲线方程：y²=x³+ax+b(mod p)
基点G，阶为q（一个大素数）
余因子h 通常为1
哈希函数：
H1:即消息到标量的映射。例如，可采用SHA-256。Mod q
H2:即用于生成每次更新时的X。可使用ShA-256。mod p
H_f: 固件哈希函数，如SHA-256。Mod p   
设备唯一秘密：UDS，长度至少256位，存储在安全硬件中。
密钥派生函数：KDF，如HKDF。
二、详细流程
阶段1：初始化（设备生产或首次注册）
步骤1.1：生成变色龙哈希密钥对
	设备从 UDS 派生两个随机数k 和y：
k = KDF(UDS, "Chameleon-Hash-k", 32) mod q
y = KDF(UDS, "Chameleon-Hash-y", 32) mod q
	计算公钥：K = k * G、Y = y * G
步骤1.2：生成初始设备密钥对和固件度量
	设备加载初始固件 Firm_old，计算固件哈希并派生初始设备通信密钥对：
(pk, sk) = KDF(HMAC(UDS, Hash(FirmOld)))
步骤1.3：计算初始变色龙哈希值（锚点）
	设设备序列号为deviceID, 定义版本号version，version值单调递增，每次更新+1，禁止回退、跳号，初始version为0，计算：
X0 = H2(version0||deviceID) 
	构造初始消息 m0：
m0 = pk0 || H0，H0为hash(FirmOld)
3. 选择一个随机数r0 ∈ [1, q-1]。
4. 计算初始变色龙哈希值 h：
h = X0 * H1(m0, K) * G + r0 * Y(modq)
步骤1.4：CA签发身份证书（Id-Cert）
	设备构造证书签名请求（CSR），包含：
subject: 设备标识（如deviceID）
subjectPublicKeyInfo: 包含变色龙哈希公钥 hk（即K 和Y 两个点）
扩展字段：包含锚点哈希值h（作为自定义扩展）
	CA验证设备身份后，使用自己的私钥对CSR进行签名，生成标准X.509证书 Id-Cert。此证书的公钥即为hk。
	设备安全存储以下信息：
Id-Cert、陷门私钥tk = (k, y)、当前状态：
State-Attestation_v1 = {
version: version0,

deviceID: deviceID,
prevPK:---,
currentPK: pk0,
firmwareHash: H0,
randomR: r0  
}  
使用当前私钥sk0对该状态声明进行签名：
Sig_Device_v1 = ECDSA.Sign(sk0, SHA256(State-Attestation_v1))

阶段2：固件无感升级
假设设备当前运行固件版本为Firm_new，对应状态为(pk1,H1,r1)。现在要热升级到FirmNew。
步骤2.1：后台准备（不中断业务）
生成新的版本号version1.
	计算新固件哈希并派生新的设备通信密钥对：
(pk1, sk1 = KDF(HMAC(UDS, Hash(FirmNew))))
计算新的X1 = H2(version1||deviceID) 
	从安全存储中读取上一次使用的随机数r0。
	计算新的随机数r0：
构造旧消息 m0 = pk0 || H0； 构造新消息 m1 = pk1 || H1。
计算：
ΔH =   (X0*H1(m0, K) – X1*H1(m1, K) ) mod q
r1 = ( r0 + (ΔH * y^{-1} mod q) ) mod q
步骤2.2：生成新的状态声明
	构造新的状态声明 State-Attestation_v2：
State-Attestation_v2 = {
version: version1,
deviceID: deviceID,
prevPK:pk0,
currentPK: pk1,
firmwareHash: H1,
randomR: r1
}   
2．构造独立更新声明update
Update = {
    old_state_hash: SHA256(State-Attestation_v1),
    new_state_hash: SHA256(State-Attestation_v2),
    version_old: version0,
    version_new:version1
}
使用旧私钥sk0对其签名：Sig_Update = ECDSA.Sign(sk0, SHA256(Update))，签名后旧私钥立刻销毁
3.使用新通信私钥sk2 对 State-Attestation_v2 进行签名：
Sig_Device_v2 = ECDSA.Sign(sk1, SHA256(State-Attestation_v2))
4.将 State-Attestation_v2 和、Sig_Device_v2 、Update、Sig_Update组合成可传输的证明包
步骤2.3：状态切换
	立即将新生成的证明包用于所有新建立的连接。
	旧连接可以继续使用旧的状态声明 State-Attestation_v1 直至会话结束，实现平滑过渡。
	更新安全存储中的当前状态为 (pk1, H1, r1)。
之后的更新按上面的过程以此类推。
阶段3：远程验证
验证方收到设备发来的证明包，包含：
	Id-Cert
	State-Attestation
	Sig_Device
步骤3.1：验证身份证书
	使用CA根证书验证Id-Cert的签名，确保证书真实有效。
	从 Id-Cert 中提取 subject（deviceID）、公钥hk = (K, Y) 和锚点哈希h
步骤3.2：验证状态声明的一致性
	核对 State-Attestation 中的 deviceID 与 Id-Cert 中的 subject 是否一致。核对版本号version是否正确，该版本号需大于0且大于之前所有的版本号，不符合则直接拒绝。
	从当前State-Attestation中取出currentPK（记为pk）、firmwareHash（记为H）和 randomR（记为 r）,当前版本（记为version）。
	计算当前标签对应的标量：X = H2(version||deviceID)，其中deviceID为设备序列号。
	构造消息：m = pk || H。
	计算变色龙哈希值：
h' = X * H1(m, K) * G + r * Y (modq)
	比较 h' 与从 Id-Cert 中提取的h是否相等（作为曲线点比较）。若相等，则通过；否则拒绝。
	从State-Attestation取出prevPK,验证Sig_Update签名正确性。验证通过则签名完全
步骤3.3：验证设备持有性
使用 State-Attestation 中的currentPK（即pk）验证签名 Sig_Device：
ECDSA.Verify(pk, SHA256(State-Attestation), Sig_Device)
若验证通过，则证明设备确实拥有当前私钥。全部验证通过后，验证方即可确信：设备当前运行的是固件哈希为 H 的版本，且其通信公钥为 pk。
