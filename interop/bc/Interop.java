// Interop checks pqtsa against BouncyCastle, an independent implementation of
// RFC 3161, RFC 9882 (ML-DSA in CMS) and RFC 4998.
//
//   java Interop verify-token TOKEN CERT          BouncyCastle verifies a pqtsa token
//   java Interop verify-er RECORD DATA CERT...    BouncyCastle verifies a pqtsa evidence record
//   java Interop make DIR                         BouncyCastle makes tokens and records for pqtsa
import java.io.FileReader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.tsp.ArchiveTimeStamp;
import org.bouncycastle.asn1.tsp.ArchiveTimeStampChain;
import org.bouncycastle.asn1.tsp.EvidenceRecord;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.ExtendedKeyUsage;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.SignerInformationVerifier;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.DigestCalculator;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.bouncycastle.tsp.TSPAlgorithms;
import org.bouncycastle.tsp.TimeStampRequest;
import org.bouncycastle.tsp.TimeStampRequestGenerator;
import org.bouncycastle.tsp.TimeStampResponse;
import org.bouncycastle.tsp.TimeStampResponseGenerator;
import org.bouncycastle.tsp.TimeStampToken;
import org.bouncycastle.tsp.TimeStampTokenGenerator;
import org.bouncycastle.tsp.ers.ERSArchiveTimeStamp;
import org.bouncycastle.tsp.ers.ERSArchiveTimeStampGenerator;
import org.bouncycastle.tsp.ers.ERSByteData;
import org.bouncycastle.tsp.ers.ERSEvidenceRecord;
import org.bouncycastle.util.encoders.Hex;

public class Interop {
    static DigestCalculatorProvider dcp;

    public static void main(String[] args) throws Exception {
        Security.addProvider(new BouncyCastleProvider());
        dcp = new JcaDigestCalculatorProviderBuilder().setProvider("BC").build();
        switch (args[0]) {
            case "verify-token" -> verifyToken(args[1], args[2]);
            case "verify-er" -> verifyER(args);
            case "make" -> make(Path.of(args[1]));
            default -> throw new IllegalArgumentException(args[0]);
        }
    }

    static List<X509CertificateHolder> readCerts(String path) throws Exception {
        List<X509CertificateHolder> out = new ArrayList<>();
        try (PEMParser p = new PEMParser(new FileReader(path))) {
            for (Object o; (o = p.readObject()) != null; ) {
                out.add((X509CertificateHolder) o);
            }
        }
        return out;
    }

    static SignerInformationVerifier verifierFor(TimeStampToken t, List<X509CertificateHolder> certs) throws Exception {
        for (X509CertificateHolder c : certs) {
            if (t.getSID().match(c)) {
                return new JcaSimpleSignerInfoVerifierBuilder().setProvider("BC").build(c);
            }
        }
        throw new IllegalStateException("no trusted certificate matches the token's signer");
    }

    static void verifyToken(String tokenPath, String certPath) throws Exception {
        TimeStampToken t = new TimeStampToken(new CMSSignedData(Files.readAllBytes(Path.of(tokenPath))));
        // Checks the signature, the signing-certificate-v2 attribute, the
        // certificate's validity at genTime and its critical timeStamping EKU.
        t.validate(verifierFor(t, readCerts(certPath)));
        System.out.println("token OK " + Hex.toHexString(t.getTimeStampInfo().getMessageImprintDigest())
            + " " + t.getTimeStampInfo().getGenTime().toInstant()
            + " " + t.toCMSSignedData().getSignerInfos().iterator().next().getEncryptionAlgOID());
    }

    static void verifyER(String[] args) throws Exception {
        byte[] data = Files.readAllBytes(Path.of(args[2]));
        List<X509CertificateHolder> certs = new ArrayList<>();
        for (int i = 3; i < args.length; i++) {
            certs.addAll(readCerts(args[i]));
        }
        // The constructor checks every chain: each time-stamp renewal covers
        // the time-stamp before it.
        ERSEvidenceRecord er = new ERSEvidenceRecord(Files.readAllBytes(Path.of(args[1])), dcp);
        // The data (and, after hash-tree renewal, the earlier chains) is
        // covered by the latest chain.
        er.validatePresent(new ERSByteData(data), new Date());
        int n = 0;
        for (ArchiveTimeStampChain chain : er.toASN1Structure().getArchiveTimeStampSequence().getArchiveTimeStampChains()) {
            for (ArchiveTimeStamp ats : chain.getArchiveTimestamps()) {
                TimeStampToken t = new TimeStampToken(ats.getTimeStamp());
                t.validate(verifierFor(t, certs));
                n++;
            }
        }
        System.out.println("record OK, " + n + " time-stamps");
    }

    // A BouncyCastle TSA with an ML-DSA-65 key.
    static class TSA {
        final X509Certificate cert;
        final TimeStampResponseGenerator gen;
        BigInteger serial = BigInteger.ONE;

        TSA(String name) throws Exception {
            KeyPair kp = KeyPairGenerator.getInstance("ML-DSA-65", "BC").generateKeyPair();
            X500Name n = new X500Name("CN=" + name);
            Date now = new Date();
            JcaX509v3CertificateBuilder b = new JcaX509v3CertificateBuilder(n, new BigInteger(64, new SecureRandom()),
                new Date(now.getTime() - 3600_000L), new Date(now.getTime() + 24 * 3600_000L), n, kp.getPublic());
            b.addExtension(Extension.extendedKeyUsage, true, new ExtendedKeyUsage(KeyPurposeId.id_kp_timeStamping));
            cert = new JcaX509CertificateConverter().setProvider("BC")
                .getCertificate(b.build(new JcaContentSignerBuilder("ML-DSA-65").setProvider("BC").build(kp.getPrivate())));
            TimeStampTokenGenerator tg = new TimeStampTokenGenerator(
                new JcaSimpleSignerInfoGeneratorBuilder().setProvider("BC").build("ML-DSA-65", kp.getPrivate(), cert),
                dcp.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256)),
                new ASN1ObjectIdentifier("1.3.6.1.4.1.99999.1"));
            tg.addCertificates(new JcaCertStore(List.of(cert)));
            gen = new TimeStampResponseGenerator(tg, TSPAlgorithms.ALLOWED);
        }

        TimeStampResponse answer(TimeStampRequest req) throws Exception {
            serial = serial.add(BigInteger.ONE);
            return gen.generate(req, serial, new Date());
        }

        void writeCert(Path p) throws Exception {
            try (JcaPEMWriter w = new JcaPEMWriter(Files.newBufferedWriter(p))) {
                w.writeObject(cert);
            }
        }
    }

    static void make(Path dir) throws Exception {
        Files.createDirectories(dir);
        TSA tsa = new TSA("BouncyCastle TSA");
        tsa.writeCert(dir.resolve("bc-tsa.pem"));
        TimeStampRequestGenerator qg = new TimeStampRequestGenerator();
        qg.setCertReq(true);

        // A plain token over a document.
        byte[] doc = "a document time-stamped by BouncyCastle".getBytes();
        Files.write(dir.resolve("bc-doc"), doc);
        DigestCalculator sha512 = dcp.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512));
        TimeStampResponse r = tsa.answer(qg.generate(TSPAlgorithms.SHA512, digest(sha512, doc), BigInteger.TEN));
        Files.write(dir.resolve("bc-doc.tst"), r.getTimeStampToken().getEncoded());

        // Evidence records over 5 documents under one time-stamp.
        ERSArchiveTimeStampGenerator g = new ERSArchiveTimeStampGenerator(dcp.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512)));
        List<byte[]> docs = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            byte[] d = ("BouncyCastle sealed document " + i).getBytes();
            docs.add(d);
            Files.write(dir.resolve("bc-sealed-" + i), d);
            g.addData(new ERSByteData(d));
        }
        r = tsa.answer(g.generateTimeStampRequest(qg));
        List<ERSArchiveTimeStamp> atss = g.generateArchiveTimeStamps(r);
        for (int i = 0; i < atss.size(); i++) {
            EvidenceRecord er = new EvidenceRecord(null, null, atss.get(i).toASN1Structure());
            Files.write(dir.resolve("bc-sealed-" + i + ".ers"), er.getEncoded());
        }

        // A lone document, then a time-stamp renewal and a hash-tree renewal
        // (SHA-512 to SHA3-512) by a second TSA.
        ERSArchiveTimeStampGenerator g1 = new ERSArchiveTimeStampGenerator(dcp.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha512)));
        byte[] lone = "BouncyCastle renewed document".getBytes();
        Files.write(dir.resolve("bc-renewed"), lone);
        g1.addData(new ERSByteData(lone));
        r = tsa.answer(g1.generateTimeStampRequest(qg));
        ERSEvidenceRecord er = new ERSEvidenceRecord(new EvidenceRecord(null, null, g1.generateArchiveTimeStamp(r).toASN1Structure()), dcp);
        TSA tsa2 = new TSA("BouncyCastle TSA 2");
        tsa2.writeCert(dir.resolve("bc-tsa2.pem"));
        er = er.renewTimeStamp(tsa2.answer(er.generateTimeStampRenewalRequest(qg)));
        DigestCalculator sha3 = dcp.get(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha3_512));
        er = er.renewHash(sha3, new ERSByteData(lone), tsa2.answer(er.generateHashRenewalRequest(sha3, new ERSByteData(lone), qg)));
        Files.write(dir.resolve("bc-renewed.ers"), er.getEncoded());
        System.out.println("made");
    }

    static byte[] digest(DigestCalculator c, byte[] data) throws Exception {
        c.getOutputStream().write(data);
        c.getOutputStream().close();
        return c.getDigest();
    }
}
