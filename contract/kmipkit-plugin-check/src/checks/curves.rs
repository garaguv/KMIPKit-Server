//! The curves that a backend declares besides those of always, of check 12: a pair is on the
//! curve that was asked for, and signs with it.

use super::*;

fn nid_of(curve: Enumerated<RecommendedCurve>) -> Option<Nid> {
    Some(match curve.known()? {
        RecommendedCurve::P224 => Nid::SECP224R1,
        RecommendedCurve::Brainpoolp256r1 => Nid::BRAINPOOL_P256R1,
        RecommendedCurve::Brainpoolp384r1 => Nid::BRAINPOOL_P384R1,
        RecommendedCurve::Brainpoolp512r1 => Nid::BRAINPOOL_P512R1,
        RecommendedCurve::Secp256k1 => Nid::SECP256K1,
        _ => return None,
    })
}

/// How many were tried.
pub(super) fn other_curves(run: &mut Run<'_>) -> Result<usize, Stop> {
    let mut tried = 0;
    for curve in run.capabilities.curves.clone() {
        let Some(nid) = nid_of(curve) else {
            run.note(format!("the checker does not know the curve {curve}"));
            continue;
        };
        let group = own(EcGroup::from_curve_name(nid))?;
        let algorithm = CryptographicAlgorithm::Ec.into();
        let mut spec = KeySpec::new(KeyClass::Private, Some(algorithm), group.order_bits());
        spec.curve = Some(curve);
        let calls = [Call::CreateKeyPair, Call::ImportKey];
        let mut calls = calls
            .into_iter()
            .filter(|call| run.declares_for(*call, &spec));
        let Some(call) = calls.next() else {
            return fail(format!(
                "curves has {curve}, and supports has no key on a curve of {} bits",
                spec.length_bits
            ));
        };
        let material = match call {
            Call::ImportKey => {
                let key = EcKey::generate(&group).and_then(PKey::from_ec_key);
                let key = own(key.and_then(|key| key.private_key_to_pkcs8()))?;
                Some(Material::clear(KeyClass::Private, key))
            }
            _ => None,
        };
        let parameters = CryptographicParameters::new()
            .cryptographic_algorithm(CryptographicAlgorithm::Ec)
            .hashing_algorithm(HashingAlgorithm::Sha256);
        let id = run.id();
        let way = Way::new(CryptographicUsageMask::SIGN, parameters.clone());
        let created = run.ask(&run.ctx(), &id, (call, &spec, &way), false, material);
        let created = ok(
            &format!("a private key on {curve}, which is declared,"),
            created,
        )?;
        run.made_to_use(&id, &created)?;
        tried += 1;
        let der = created.facts.public_key.as_deref().unwrap_or_default();
        let public = PKey::public_key_from_der(der).ok();
        let is_on = |key: &PKey<Public>| {
            key.ec_key()
                .is_ok_and(|key| key.group().curve_name() == Some(nid))
        };
        let Some(public) = public.filter(is_on).filter(|_| created.facts.spec == spec) else {
            return fail(format!(
                "a private key on {curve} was asked for, and the facts are of another: {:?}",
                created.facts.spec
            ));
        };
        if !run.declares_for(Call::Sign, &spec) {
            continue;
        }
        let data = pattern(100);
        let request = Sign::new(&parameters, ToSign::Data(&data));
        let signed = run.backend.sign(&run.ctx(), &id, &created.key, &request);
        let signature = ok(&format!("sign, on {curve},"), signed)?.signature;
        let verifies = openssl::sign::Verifier::new(MessageDigest::sha256(), &public)
            .and_then(|mut it| it.verify_oneshot(&signature.unwrap_or_default(), &data));
        ensure!(
            verifies.unwrap_or(false),
            "the signature on {curve} does not verify with the public key of the pair"
        );
    }
    Ok(tried)
}
