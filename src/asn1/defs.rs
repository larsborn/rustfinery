//! A port of `refinery.lib.asn1.defs`: the schemas of the formats that the reader knows.

use std::sync::OnceLock;

use super::compiler::{compile, Module};
use super::schema::*;

const X509: &str = r#"
    PKIX1 DEFINITIONS EXPLICIT TAGS ::= BEGIN

        AlgorithmIdentifier ::= SEQUENCE {
            algorithm   OBJECT IDENTIFIER,
            parameters  ANY OPTIONAL
        }

        Time ::= CHOICE {
            utcTime     UTCTime,
            generalTime GeneralizedTime
        }

        AttributeTypeAndValue ::= SEQUENCE {
            type  OBJECT IDENTIFIER,
            value ANY
        }

        RDN ::= SET OF AttributeTypeAndValue

        Name ::= SEQUENCE OF RDN

        Validity ::= SEQUENCE {
            notBefore Time,
            notAfter  Time
        }

        SubjectPublicKeyInfo ::= SEQUENCE {
            algorithm        AlgorithmIdentifier,
            subjectPublicKey BIT STRING
        }

        Extension ::= SEQUENCE {
            extnID   OBJECT IDENTIFIER,
            critical BOOLEAN DEFAULT FALSE,
            extnValue OCTET STRING
        }

        Extensions ::= SEQUENCE OF Extension

        TBSCertificate ::= SEQUENCE {
            version         [0] EXPLICIT INTEGER DEFAULT 0,
            serialNumber    INTEGER,
            signature       AlgorithmIdentifier,
            issuer          Name,
            validity        Validity,
            subject         Name,
            subjectPublicKeyInfo SubjectPublicKeyInfo,
            issuerUniqueID  [1] IMPLICIT BIT STRING OPTIONAL,
            subjectUniqueID [2] IMPLICIT BIT STRING OPTIONAL,
            extensions      [3] EXPLICIT Extensions OPTIONAL
        }

        Certificate ::= SEQUENCE {
            tbsCertificate     TBSCertificate,
            signatureAlgorithm AlgorithmIdentifier,
            signatureValue     BIT STRING
        }

        RevokedCertificate ::= SEQUENCE {
            userCertificate   INTEGER,
            revocationDate    Time,
            crlEntryExtensions Extensions OPTIONAL
        }

        TBSCertList ::= SEQUENCE {
            version             INTEGER OPTIONAL,
            signature           AlgorithmIdentifier,
            issuer              Name,
            thisUpdate          Time,
            nextUpdate          Time OPTIONAL,
            revokedCertificates SEQUENCE OF RevokedCertificate OPTIONAL,
            crlExtensions       [0] EXPLICIT Extensions OPTIONAL
        }

        CertificateList ::= SEQUENCE {
            tbsCertList        TBSCertList,
            signatureAlgorithm AlgorithmIdentifier,
            signatureValue     BIT STRING
        }

        CertificationRequestInfo ::= SEQUENCE {
            version    INTEGER,
            subject    Name,
            subjectPKInfo SubjectPublicKeyInfo,
            attributes [0] IMPLICIT ANY OPTIONAL
        }

        CertificationRequest ::= SEQUENCE {
            certificationRequestInfo CertificationRequestInfo,
            signatureAlgorithm       AlgorithmIdentifier,
            signature                BIT STRING
        }

    END
"#;

const RSA: &str = r#"
    PKCS1 DEFINITIONS EXPLICIT TAGS ::= BEGIN

        RSAPrivateKey ::= SEQUENCE {
            version         INTEGER,
            modulus         INTEGER,
            publicExponent  INTEGER,
            privateExponent INTEGER,
            prime1          INTEGER,
            prime2          INTEGER,
            exponent1       INTEGER,
            exponent2       INTEGER,
            coefficient     INTEGER
        }

        RSAPublicKey ::= SEQUENCE {
            modulus        INTEGER,
            publicExponent INTEGER
        }

        RSASSA-PSS-params ::= SEQUENCE {
            hashAlgorithm    [0] AlgorithmIdentifier OPTIONAL,
            maskGenAlgorithm [1] AlgorithmIdentifier OPTIONAL,
            saltLength       [2] INTEGER DEFAULT 20,
            trailerField     [3] INTEGER DEFAULT 1
        }

    END
"#;

const DSA: &str = r#"
    PKIX1Algorithms88 DEFINITIONS EXPLICIT TAGS ::= BEGIN

        Dss-Parms ::= SEQUENCE {
            p INTEGER,
            q INTEGER,
            g INTEGER
        }

        DSAPublicKey ::= INTEGER

    END
"#;

const CMS: &str = r#"
    CMS DEFINITIONS IMPLICIT TAGS ::= BEGIN

        Attribute ::= SEQUENCE {
            attrType   OBJECT IDENTIFIER,
            attrValues SET OF ANY
        }

        EncapsulatedContentInfo ::= SEQUENCE {
            eContentType OBJECT IDENTIFIER,
            eContent     [0] EXPLICIT ANY OPTIONAL
        }

        IssuerAndSerialNumber ::= SEQUENCE {
            issuer       Name,
            serialNumber INTEGER
        }

        SignerIdentifier ::= CHOICE {
            issuerAndSerialNumber IssuerAndSerialNumber,
            subjectKeyIdentifier  [0] OCTET STRING
        }

        SignerInfo ::= SEQUENCE {
            version            INTEGER,
            sid                SignerIdentifier,
            digestAlgorithm    AlgorithmIdentifier,
            signedAttrs        [0] IMPLICIT SET OF Attribute OPTIONAL,
            signatureAlgorithm AlgorithmIdentifier,
            signature          OCTET STRING,
            unsignedAttrs      [1] IMPLICIT SET OF Attribute OPTIONAL
        }

        CertificateChoices ::= CHOICE {
            certificate         Certificate,
            extendedCertificate [0] IMPLICIT ANY,
            v1AttrCert          [1] IMPLICIT ANY,
            v2AttrCert          [2] IMPLICIT ANY,
            other               [3] IMPLICIT ANY
        }

        SignedData ::= SEQUENCE {
            version          INTEGER,
            digestAlgorithms SET OF AlgorithmIdentifier,
            encapContentInfo EncapsulatedContentInfo,
            certificates     [0] IMPLICIT SET OF CertificateChoices OPTIONAL,
            crls             [1] IMPLICIT ANY OPTIONAL,
            signerInfos      SET OF SignerInfo
        }

        ContentInfo ::= SEQUENCE {
            contentType OBJECT IDENTIFIER,
            content     [0] EXPLICIT ANY OPTIONAL
        }

        SignedContentInfo ::= SEQUENCE {
            contentType OBJECT IDENTIFIER,
            content     [0] EXPLICIT SignedData OPTIONAL
        }

        EncryptedContentInfo ::= SEQUENCE {
            contentType                OBJECT IDENTIFIER,
            contentEncryptionAlgorithm AlgorithmIdentifier,
            encryptedContent           [0] IMPLICIT OCTET STRING OPTIONAL
        }

        EncryptedData ::= SEQUENCE {
            version              INTEGER,
            encryptedContentInfo EncryptedContentInfo,
            unprotectedAttrs     [1] IMPLICIT SET OF Attribute OPTIONAL
        }

    END
"#;

const PKCS8: &str = r#"
    PKCS8 DEFINITIONS EXPLICIT TAGS ::= BEGIN

        PrivateKeyInfo ::= SEQUENCE {
            version             INTEGER,
            privateKeyAlgorithm AlgorithmIdentifier,
            privateKey          OCTET STRING
        }

        EncryptedPrivateKeyInfo ::= SEQUENCE {
            encryptionAlgorithm AlgorithmIdentifier,
            encryptedData       OCTET STRING
        }

    END
"#;

const EC: &str = r#"
    EC DEFINITIONS EXPLICIT TAGS ::= BEGIN

        ECPrivateKey ::= SEQUENCE {
            version    INTEGER,
            privateKey OCTET STRING,
            parameters [0] EXPLICIT ANY OPTIONAL,
            publicKey  [1] EXPLICIT BIT STRING OPTIONAL
        }

        ECDSASigValue ::= SEQUENCE {
            r INTEGER,
            s INTEGER
        }

    END
"#;

const PKCS12: &str = r#"
    PKCS12 DEFINITIONS IMPLICIT TAGS ::= BEGIN

        DigestInfo ::= SEQUENCE {
            digestAlgorithm AlgorithmIdentifier,
            digest          OCTET STRING
        }

        MacData ::= SEQUENCE {
            mac        DigestInfo,
            macSalt    OCTET STRING,
            iterations INTEGER DEFAULT 1
        }

        AuthenticatedSafeInfo ::= SEQUENCE {
            contentType OBJECT IDENTIFIER,
            content     [0] EXPLICIT ANY OPTIONAL
        }

        SafeContentsInfo ::= SEQUENCE {
            contentType OBJECT IDENTIFIER,
            content     [0] EXPLICIT ANY OPTIONAL
        }

        AuthenticatedSafe ::= SEQUENCE OF SafeContentsInfo

        SafeBag ::= SEQUENCE {
            bagId         OBJECT IDENTIFIER,
            bagValue      [0] EXPLICIT ANY,
            bagAttributes SET OF Attribute OPTIONAL
        }

        SafeContents ::= SEQUENCE OF SafeBag

        CertBag ::= SEQUENCE {
            certId    OBJECT IDENTIFIER,
            certValue [0] EXPLICIT ANY
        }

        CRLBag ::= SEQUENCE {
            crlId    OBJECT IDENTIFIER,
            crlValue [0] EXPLICIT ANY
        }

        SecretBag ::= SEQUENCE {
            secretTypeId OBJECT IDENTIFIER,
            secretValue  [0] EXPLICIT ANY
        }

        PFX ::= SEQUENCE {
            version  INTEGER,
            authSafe AuthenticatedSafeInfo,
            macData  MacData OPTIONAL
        }

    END
"#;

const TSP: &str = r#"
    TSP DEFINITIONS IMPLICIT TAGS ::= BEGIN

        MessageImprint ::= SEQUENCE {
            hashAlgorithm AlgorithmIdentifier,
            hashedMessage OCTET STRING
        }

        TimeStampReq ::= SEQUENCE {
            version        INTEGER,
            messageImprint MessageImprint,
            reqPolicy      OBJECT IDENTIFIER OPTIONAL,
            nonce          INTEGER OPTIONAL,
            certReq        BOOLEAN DEFAULT FALSE,
            extensions     [0] IMPLICIT Extensions OPTIONAL
        }

        PKIStatusInfo ::= SEQUENCE {
            status     INTEGER,
            statusString SEQUENCE OF UTF8String OPTIONAL,
            failInfo   BIT STRING OPTIONAL
        }

        TimeStampResp ::= SEQUENCE {
            status         PKIStatusInfo,
            timeStampToken ContentInfo OPTIONAL
        }

        Accuracy ::= SEQUENCE {
            seconds INTEGER OPTIONAL,
            millis  [0] INTEGER OPTIONAL,
            micros  [1] INTEGER OPTIONAL
        }

        TSTInfo ::= SEQUENCE {
            version        INTEGER,
            policy         OBJECT IDENTIFIER,
            messageImprint MessageImprint,
            serialNumber   INTEGER,
            genTime        GeneralizedTime,
            accuracy       Accuracy OPTIONAL,
            ordering       BOOLEAN DEFAULT FALSE,
            nonce          INTEGER OPTIONAL,
            tsa            [0] EXPLICIT ANY OPTIONAL,
            extensions     [1] IMPLICIT Extensions OPTIONAL
        }

    END
"#;

const SPC: &str = r#"
    SPC DEFINITIONS IMPLICIT TAGS ::= BEGIN
        SpcString ::= CHOICE {
            unicode [0] IMPLICIT BMPString,
            ascii   [1] IMPLICIT IA5String
        }
        SpcSerializedObject ::= SEQUENCE {
            classId        OCTET STRING,
            serializedData OCTET STRING
        }
        SpcLink ::= CHOICE {
            url      [0] IMPLICIT IA5String,
            moniker  [1] IMPLICIT SpcSerializedObject,
            file     [2] EXPLICIT SpcString
        }
        SpcSpOpusInfo ::= SEQUENCE {
            programName [0] EXPLICIT SpcString OPTIONAL,
            moreInfo    [1] EXPLICIT SpcLink OPTIONAL
        }
        SpcAttributeTypeAndOptionalValue ::= SEQUENCE {
            type  OBJECT IDENTIFIER,
            value ANY OPTIONAL
        }
        SpcIndirectDataContent ::= SEQUENCE {
            data          SpcAttributeTypeAndOptionalValue,
            messageDigest DigestInfo
        }
        SpcPeImageData ::= SEQUENCE {
            flags BIT STRING OPTIONAL,
            file  [0] EXPLICIT SpcLink OPTIONAL
        }
    END
"#;

const OCSP: &str = r#"
    OCSP DEFINITIONS EXPLICIT TAGS ::= BEGIN

        CertID ::= SEQUENCE {
            hashAlgorithm  AlgorithmIdentifier,
            issuerNameHash OCTET STRING,
            issuerKeyHash  OCTET STRING,
            serialNumber   INTEGER
        }

        Request ::= SEQUENCE {
            reqCert                 CertID,
            singleRequestExtensions [0] EXPLICIT Extensions OPTIONAL
        }

        TBSRequest ::= SEQUENCE {
            version            [0] EXPLICIT INTEGER DEFAULT 0,
            requestorName      [1] EXPLICIT ANY OPTIONAL,
            requestList        SEQUENCE OF Request,
            requestExtensions  [2] EXPLICIT Extensions OPTIONAL
        }

        Signature ::= SEQUENCE {
            signatureAlgorithm AlgorithmIdentifier,
            signature          BIT STRING,
            certs              [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL
        }

        OCSPRequest ::= SEQUENCE {
            tbsRequest         TBSRequest,
            optionalSignature  [0] EXPLICIT Signature OPTIONAL
        }

        ResponseBytes ::= SEQUENCE {
            responseType OBJECT IDENTIFIER,
            response     OCTET STRING
        }

        OCSPResponse ::= SEQUENCE {
            responseStatus ENUMERATED,
            responseBytes  [0] EXPLICIT ResponseBytes OPTIONAL
        }

        ResponderID ::= CHOICE {
            byName [1] Name,
            byKey  [2] OCTET STRING
        }

        RevokedInfo ::= SEQUENCE {
            revocationTime   GeneralizedTime,
            revocationReason [0] EXPLICIT ENUMERATED OPTIONAL
        }

        CertStatus ::= CHOICE {
            good    [0] IMPLICIT NULL,
            revoked [1] IMPLICIT RevokedInfo,
            unknown [2] IMPLICIT NULL
        }

        SingleResponse ::= SEQUENCE {
            certID           CertID,
            certStatus       CertStatus,
            thisUpdate       GeneralizedTime,
            nextUpdate       [0] EXPLICIT GeneralizedTime OPTIONAL,
            singleExtensions [1] EXPLICIT Extensions OPTIONAL
        }

        ResponseData ::= SEQUENCE {
            version            [0] EXPLICIT INTEGER DEFAULT 0,
            responderID        ResponderID,
            producedAt         GeneralizedTime,
            responses          SEQUENCE OF SingleResponse,
            responseExtensions [1] EXPLICIT Extensions OPTIONAL
        }

        BasicOCSPResponse ::= SEQUENCE {
            tbsResponseData    ResponseData,
            signatureAlgorithm AlgorithmIdentifier,
            signature          BIT STRING,
            certs              [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL
        }

    END
"#;

const LDAP: &str = r#"
    LDAP DEFINITIONS IMPLICIT TAGS ::= BEGIN

        Control ::= SEQUENCE {
            controlType  OCTET STRING,
            criticality  BOOLEAN DEFAULT FALSE,
            controlValue OCTET STRING OPTIONAL
        }

        Controls ::= SEQUENCE OF Control

        LDAPResult ::= SEQUENCE {
            resultCode        ENUMERATED,
            matchedDN         OCTET STRING,
            diagnosticMessage OCTET STRING,
            referral          [3] SEQUENCE OF OCTET STRING OPTIONAL
        }

        LDAPMessage ::= SEQUENCE {
            messageID  INTEGER,
            protocolOp CHOICE {
                bindRequest    [APPLICATION 0] SEQUENCE {
                    version        INTEGER,
                    name           OCTET STRING,
                    authentication CHOICE {
                        simple [0] OCTET STRING,
                        sasl   [3] SEQUENCE {
                            mechanism   OCTET STRING,
                            credentials OCTET STRING OPTIONAL
                        }
                    }
                },
                bindResponse   [APPLICATION 1] SEQUENCE {
                    resultCode        ENUMERATED,
                    matchedDN         OCTET STRING,
                    diagnosticMessage OCTET STRING,
                    referral          [3] SEQUENCE OF OCTET STRING OPTIONAL,
                    serverSaslCreds   [7] OCTET STRING OPTIONAL
                },
                unbindRequest    [APPLICATION 2] NULL,
                searchRequest    [APPLICATION 3] SEQUENCE {
                    baseObject   OCTET STRING,
                    scope        ENUMERATED,
                    derefAliases ENUMERATED,
                    sizeLimit    INTEGER,
                    timeLimit    INTEGER,
                    typesOnly    BOOLEAN,
                    filter       ANY,
                    attributes   SEQUENCE OF OCTET STRING
                },
                searchResEntry   [APPLICATION 4] SEQUENCE {
                    objectName OCTET STRING,
                    attributes SEQUENCE OF SEQUENCE {
                        type OCTET STRING,
                        vals SET OF OCTET STRING
                    }
                },
                searchResDone    [APPLICATION 5] LDAPResult,
                modifyRequest    [APPLICATION 6] SEQUENCE {
                    object  OCTET STRING,
                    changes SEQUENCE OF SEQUENCE {
                        operation    ENUMERATED,
                        modification SEQUENCE {
                            type OCTET STRING,
                            vals SET OF OCTET STRING
                        }
                    }
                },
                modifyResponse   [APPLICATION 7] LDAPResult,
                addRequest       [APPLICATION 8] SEQUENCE {
                    entry      OCTET STRING,
                    attributes SEQUENCE OF SEQUENCE {
                        type OCTET STRING,
                        vals SET OF OCTET STRING
                    }
                },
                addResponse      [APPLICATION 9] LDAPResult,
                delRequest       [APPLICATION 10] OCTET STRING,
                delResponse      [APPLICATION 11] LDAPResult,
                modDNRequest     [APPLICATION 12] SEQUENCE {
                    entry        OCTET STRING,
                    newrdn       OCTET STRING,
                    deleteoldrdn BOOLEAN,
                    newSuperior  [0] OCTET STRING OPTIONAL
                },
                modDNResponse    [APPLICATION 13] LDAPResult,
                compareRequest   [APPLICATION 14] SEQUENCE {
                    entry OCTET STRING,
                    ava   SEQUENCE {
                        attributeDesc  OCTET STRING,
                        assertionValue OCTET STRING
                    }
                },
                compareResponse  [APPLICATION 15] LDAPResult,
                abandonRequest   [APPLICATION 16] INTEGER,
                searchReference  [APPLICATION 19] SEQUENCE OF OCTET STRING,
                extendedReq      [APPLICATION 23] SEQUENCE {
                    requestName  [0] OCTET STRING,
                    requestValue [1] OCTET STRING OPTIONAL
                },
                extendedResp     [APPLICATION 24] SEQUENCE {
                    resultCode        ENUMERATED,
                    matchedDN         OCTET STRING,
                    diagnosticMessage OCTET STRING,
                    referral          [3] SEQUENCE OF OCTET STRING OPTIONAL,
                    responseName      [10] OCTET STRING OPTIONAL,
                    responseValue     [11] OCTET STRING OPTIONAL
                },
                intermediateResponse [APPLICATION 25] SEQUENCE {
                    responseName  [0] OCTET STRING OPTIONAL,
                    responseValue [1] OCTET STRING OPTIONAL
                }
            },
            controls [0] Controls OPTIONAL
        }

    END
"#;

/// `PAGE_HASHES_CLASS_ID`
pub const PAGE_HASHES_CLASS_ID: [u8; 16] = [
    0xa6, 0xb5, 0x86, 0xd5, 0xb4, 0xa1, 0x24, 0x66, 0xae, 0x05, 0xa2, 0x17, 0xda, 0x8e, 0x60, 0xd6,
];

/// The compiled schemas and the ones that other modules refer to.
pub struct Defs {
    pub s: Schemas,
    pub certificate: SchemaId,
    pub content_info: SchemaId,
    pub signed_content_info: SchemaId,
    pub any: SchemaId,
    /// `ROOT_SCHEMAS`: name, schema and the least size of an element that is tried with it.
    pub roots: Vec<(&'static str, SchemaId, usize)>,
}

fn merged(a: &Module, b: &Module) -> Module {
    let mut m = a.clone();
    m.extend(b.iter().map(|(k, v)| (k.clone(), *v)));
    m
}

fn map(entries: &[(&'static str, SchemaId)]) -> Table {
    Table::Map(entries.iter().map(|(k, v)| (TableKey::Oid(k), *v)).collect())
}

fn build() -> Defs {
    let mut s = Schemas::new();
    let none = Module::new();
    let x509 = compile(&mut s, X509, &none);
    let rsa = compile(&mut s, RSA, &x509);
    let dsa = compile(&mut s, DSA, &none);
    let cms = compile(&mut s, CMS, &x509);
    let pkcs8 = compile(&mut s, PKCS8, &x509);
    let ec = compile(&mut s, EC, &none);
    let x509_cms = merged(&x509, &cms);
    let pkcs12 = compile(&mut s, PKCS12, &x509_cms);
    let tsp = compile(&mut s, TSP, &x509_cms);
    let spc = compile(&mut s, SPC, &merged(&x509, &pkcs12));
    let ocsp = compile(&mut s, OCSP, &x509);
    let ldap = compile(&mut s, LDAP, &none);

    let any = s.any();
    let oid = s.prim(OID);
    let octet_string = s.prim(OCTET_STRING);

    let annotate = |s: &mut Schemas, record: SchemaId, transforms: &[(&str, &'static str)]| {
        for f in s.fields_of(record).to_vec() {
            if let Some((_, t)) = transforms.iter().find(|(n, _)| *n == s.field(f).name) {
                s.fields[f as usize].transform = Some(t);
            }
        }
    };
    annotate(&mut s, x509["TBSCertificate"], &[("issuer", "name"), ("subject", "name")]);
    annotate(&mut s, cms["IssuerAndSerialNumber"], &[("issuer", "name")]);
    annotate(&mut s, cms["SignerInfo"], &[("signedAttrs", "attributes"), ("unsignedAttrs", "attributes")]);

    let signer_info = cms["SignerInfo"];
    let content_info = cms["ContentInfo"];
    let signed_data = cms["SignedData"];
    let seq_of_oid = s.push(Schema::SeqOf(oid));
    let attribute_types = map(&[
        ("1.2.840.113549.1.9.3", oid),
        ("1.2.840.113549.1.9.4", octet_string),
        ("1.2.840.113549.1.9.5", x509["Time"]),
        ("1.2.840.113549.1.9.6", signer_info),
        ("1.2.840.113549.1.9.16.2.14", content_info),
        ("1.3.6.1.4.1.311.2.1.11", seq_of_oid),
        ("1.3.6.1.4.1.311.2.1.12", spc["SpcSpOpusInfo"]),
        ("1.3.6.1.4.1.311.2.4.1", content_info),
        ("1.3.6.1.4.1.311.3.3.1", content_info),
    ]);
    let ecdsa = ec["ECDSASigValue"];
    let ecdsa_signatures = map(&[
        ("1.2.840.10045.4.1", ecdsa),
        ("1.2.840.10045.4.3.1", ecdsa),
        ("1.2.840.10045.4.3.2", ecdsa),
        ("1.2.840.10045.4.3.3", ecdsa),
        ("1.2.840.10045.4.3.4", ecdsa),
    ]);
    let private_keys = map(&[("1.2.840.113549.1.1.1", rsa["RSAPrivateKey"]), ("1.2.840.10045.2.1", ec["ECPrivateKey"])]);
    let bag_types = map(&[
        ("1.2.840.113549.1.12.10.1.1", pkcs8["PrivateKeyInfo"]),
        ("1.2.840.113549.1.12.10.1.2", pkcs8["EncryptedPrivateKeyInfo"]),
        ("1.2.840.113549.1.12.10.1.3", pkcs12["CertBag"]),
        ("1.2.840.113549.1.12.10.1.4", pkcs12["CRLBag"]),
        ("1.2.840.113549.1.12.10.1.5", pkcs12["SecretBag"]),
        ("1.2.840.113549.1.12.10.1.6", pkcs12["SafeContents"]),
    ]);
    let algorithm_parameters = map(&[
        ("1.2.840.113549.1.1.8", x509["AlgorithmIdentifier"]),
        ("1.2.840.113549.1.1.10", rsa["RSASSA-PSS-params"]),
        ("1.2.840.10040.4.1", dsa["Dss-Parms"]),
    ]);
    let public_keys = map(&[
        ("1.2.840.113549.1.1.1", any),
        ("1.2.840.113549.1.1.10", any),
        ("1.2.840.10040.4.1", dsa["DSAPublicKey"]),
    ]);

    s.declare(x509["Extension"], "extnValue", Table::One(any), None);
    s.declare(x509["AlgorithmIdentifier"], "parameters", algorithm_parameters, Some("algorithm"));
    s.declare(x509["SubjectPublicKeyInfo"], "subjectPublicKey", public_keys, Some("algorithm.algorithm"));
    s.declare(pkcs8["PrivateKeyInfo"], "privateKey", private_keys, Some("privateKeyAlgorithm.algorithm"));
    s.declare(x509["Certificate"], "signatureValue", ecdsa_signatures.clone(), Some("signatureAlgorithm.algorithm"));
    s.declare(x509["CertificateList"], "signatureValue", ecdsa_signatures.clone(), Some("signatureAlgorithm.algorithm"));
    s.declare(x509["CertificationRequest"], "signature", ecdsa_signatures.clone(), Some("signatureAlgorithm.algorithm"));
    s.declare(signer_info, "signature", ecdsa_signatures.clone(), Some("signatureAlgorithm.algorithm"));
    s.declare(cms["Attribute"], "attrValues", attribute_types, Some("attrType"));
    s.declare(content_info, "content", map(&[("1.2.840.113549.1.7.2", signed_data)]), Some("contentType"));
    let contains_tst = s.push(Schema::Contains(tsp["TSTInfo"]));
    s.declare(
        cms["EncapsulatedContentInfo"],
        "eContent",
        map(&[("1.3.6.1.4.1.311.2.1.4", spc["SpcIndirectDataContent"]), ("1.2.840.113549.1.9.16.1.4", contains_tst)]),
        Some("eContentType"),
    );
    let contains_auth = s.push(Schema::Contains(pkcs12["AuthenticatedSafe"]));
    s.declare(
        pkcs12["AuthenticatedSafeInfo"],
        "content",
        map(&[("1.2.840.113549.1.7.1", contains_auth), ("1.2.840.113549.1.7.2", signed_data)]),
        Some("contentType"),
    );
    let contains_safe = s.push(Schema::Contains(pkcs12["SafeContents"]));
    s.declare(
        pkcs12["SafeContentsInfo"],
        "content",
        map(&[("1.2.840.113549.1.7.1", contains_safe), ("1.2.840.113549.1.7.6", cms["EncryptedData"])]),
        Some("contentType"),
    );
    s.declare(pkcs12["SafeBag"], "bagValue", bag_types, Some("bagId"));
    let contains_cert = s.push(Schema::Contains(x509["Certificate"]));
    s.declare(pkcs12["CertBag"], "certValue", map(&[("1.2.840.113549.1.9.22.1", contains_cert)]), Some("certId"));
    let contains_crl = s.push(Schema::Contains(x509["CertificateList"]));
    s.declare(pkcs12["CRLBag"], "crlValue", map(&[("1.2.840.113549.1.9.23.1", contains_crl)]), Some("crlId"));
    s.declare(ocsp["ResponseBytes"], "response", map(&[("1.3.6.1.5.5.7.48.1.1", ocsp["BasicOCSPResponse"])]), Some("responseType"));
    s.declare(ocsp["BasicOCSPResponse"], "signature", ecdsa_signatures.clone(), Some("signatureAlgorithm.algorithm"));
    s.declare(ocsp["Signature"], "signature", ecdsa_signatures, Some("signatureAlgorithm.algorithm"));
    s.declare(
        spc["SpcAttributeTypeAndOptionalValue"],
        "value",
        map(&[("1.3.6.1.4.1.311.2.1.15", spc["SpcPeImageData"])]),
        Some("type"),
    );
    s.declare(
        spc["SpcSerializedObject"],
        "serializedData",
        Table::Map(vec![(TableKey::Bytes(PAGE_HASHES_CLASS_ID.to_vec()), any)]),
        Some("classId"),
    );
    s.settle();

    let roots = vec![
        ("SignedContentInfo", cms["SignedContentInfo"], 0),
        ("ContentInfo", content_info, 0),
        ("Certificate", x509["Certificate"], 0),
        ("CertificateList", x509["CertificateList"], 0),
        ("CertificationRequest", x509["CertificationRequest"], 0),
        ("PFX", pkcs12["PFX"], 64),
        ("RSAPrivateKey", rsa["RSAPrivateKey"], 64),
        ("PrivateKeyInfo", pkcs8["PrivateKeyInfo"], 16),
        ("EncryptedPrivateKeyInfo", pkcs8["EncryptedPrivateKeyInfo"], 16),
        ("ECPrivateKey", ec["ECPrivateKey"], 16),
        ("RSAPublicKey", rsa["RSAPublicKey"], 32),
        ("TimeStampResp", tsp["TimeStampResp"], 0),
        ("TimeStampReq", tsp["TimeStampReq"], 16),
        ("OCSPResponse", ocsp["OCSPResponse"], 0),
        ("OCSPRequest", ocsp["OCSPRequest"], 16),
        ("LDAPMessage", ldap["LDAPMessage"], 0),
    ];
    Defs {
        certificate: x509["Certificate"],
        content_info,
        signed_content_info: cms["SignedContentInfo"],
        any,
        roots,
        s,
    }
}

/// The schemas, compiled once.
pub fn defs() -> &'static Defs {
    static DEFS: OnceLock<Defs> = OnceLock::new();
    DEFS.get_or_init(build)
}
