CXX = gcc
CXXFLAGS = -g -Wall

OBJECTS = add_scalar.o fe.o ge.o key_exchange.o keypair.o sc.o seed.o sha512.o sign.o verify.o util.o qosign_core.o keccak256.o qosign_json.o qosign_verify.o qosign_record.o qosign_chain.o qosign_agent.o secp256r1_verify.o qosign.o
MINCRYPT_OBJECTS = libmincrypt/p256.o libmincrypt/p256_ec.o libmincrypt/p256_ecdsa.o libmincrypt/sha256.o
SECP256K1_OBJECTS = libsecp256k1/secp256k1.o libsecp256k1/secp256k1_ec.o libsecp256k1/secp256k1_ecdsa.o

# Shared objects for test targets (everything except qosign.o)
CORE_OBJECTS = add_scalar.o fe.o ge.o key_exchange.o keypair.o sc.o seed.o sha512.o sign.o verify.o util.o qosign_core.o keccak256.o qosign_json.o qosign_verify.o qosign_record.o qosign_chain.o qosign_agent.o secp256r1_verify.o

ALL_OBJECTS = ${OBJECTS} ${MINCRYPT_OBJECTS} ${SECP256K1_OBJECTS}
EXEC = qosign
DEPENDS = ${ALL_OBJECTS:.o=.d}

${EXEC} : ${ALL_OBJECTS}
	${CXX} ${CXXFLAGS} $^ -o $@
	strip $@

test_p0: test_p0.o ${CORE_OBJECTS} ${MINCRYPT_OBJECTS} ${SECP256K1_OBJECTS}
	${CXX} ${CXXFLAGS} $^ -o $@

test_p1: test_p1.o ${CORE_OBJECTS} ${MINCRYPT_OBJECTS} ${SECP256K1_OBJECTS}
	${CXX} ${CXXFLAGS} $^ -o $@

test_p2: test_p2.o ${CORE_OBJECTS} ${MINCRYPT_OBJECTS} ${SECP256K1_OBJECTS}
	${CXX} ${CXXFLAGS} $^ -o $@

test_p3: test_p3.o ${CORE_OBJECTS} ${MINCRYPT_OBJECTS} ${SECP256K1_OBJECTS}
	${CXX} ${CXXFLAGS} $^ -o $@

test_p4: test_p4.o ${CORE_OBJECTS} ${MINCRYPT_OBJECTS} ${SECP256K1_OBJECTS}
	${CXX} ${CXXFLAGS} $^ -o $@

%.o : %.c
	${CXX} ${CXXFLAGS} -MMD -c $< -o $@

libmincrypt/%.o : libmincrypt/%.c
	${CXX} ${CXXFLAGS} -MMD -c $< -o $@

libsecp256k1/%.o : libsecp256k1/%.c
	${CXX} ${CXXFLAGS} -MMD -c $< -o $@

-include ${DEPENDS}

clean:
	rm -f ${DEPENDS} ${ALL_OBJECTS} ${EXEC} ${EXEC}.out test_p0 test_p0.o test_p0.d test_p1 test_p1.o test_p1.d test_p2 test_p2.o test_p2.d test_p3 test_p3.o test_p3.d test_p4 test_p4.o test_p4.d

.PHONY: clean test_p0 test_p1 test_p2 test_p3 test_p4
