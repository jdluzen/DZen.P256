use p256::{
    elliptic_curve::{
        ff::PrimeField,
        sec1::{FromEncodedPoint, ToEncodedPoint},
    },
    AffinePoint, EncodedPoint, FieldBytes, FieldElement, ProjectivePoint, Scalar,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn digest(label: &str, index: u32) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(b"DZen.P256 RustCrypto interop v1");
    hash.update(label.as_bytes());
    hash.update(index.to_be_bytes());
    hash.finalize().to_vec()
}

fn reduce(bytes: &[u8]) -> Scalar {
    bytes.iter().fold(Scalar::ZERO, |acc, &b| {
        acc * Scalar::from(256u64) + Scalar::from(b as u64)
    })
}

fn scalar_bytes(scalar: Scalar) -> String {
    hex::encode(scalar.to_repr())
}

fn field_bytes(field: FieldElement) -> String {
    hex::encode(field.to_repr())
}

fn field_from_digest(label: &str, index: u32) -> FieldElement {
    let bytes: [u8; 32] = digest(label, index).try_into().unwrap();
    Option::<FieldElement>::from(FieldElement::from_repr(FieldBytes::from(bytes))).unwrap()
}

fn point_bytes(point: ProjectivePoint, compressed: bool) -> String {
    hex::encode(
        AffinePoint::from(point)
            .to_encoded_point(compressed)
            .as_bytes(),
    )
}

fn scalar_is_canonical(bytes: &[u8]) -> bool {
    if bytes.len() != 32 {
        return false;
    }
    let array: [u8; 32] = bytes.try_into().unwrap();
    bool::from(Scalar::from_repr(FieldBytes::from(array)).is_some())
}

fn point_is_valid(bytes: &[u8]) -> bool {
    EncodedPoint::from_bytes(bytes)
        .ok()
        .map(|encoded| bool::from(AffinePoint::from_encoded_point(&encoded).is_some()))
        .unwrap_or(false)
}

fn main() {
    let mut cases = Vec::new();
    let mut field_cases = Vec::new();
    for i in 0..16 {
        let wide = [digest("wide-a", i), digest("wide-b", i)].concat();
        let a = match i {
            0 => Scalar::ZERO,
            1 => Scalar::ONE,
            2 => -Scalar::ONE,
            _ => reduce(&digest("a", i)),
        };
        let b = match i {
            0 => Scalar::ONE,
            1 => -Scalar::ONE,
            2 => Scalar::ONE,
            _ => reduce(&digest("b", i)),
        };
        let p = ProjectivePoint::GENERATOR * a;
        let q = ProjectivePoint::GENERATOR * b;
        cases.push(json!({
            "a": scalar_bytes(a), "b": scalar_bytes(b),
            "add": scalar_bytes(a + b), "subtract": scalar_bytes(a - b),
            "multiply": scalar_bytes(a * b), "negate": scalar_bytes(-a),
            "inverse": if a == Scalar::ZERO { None } else { Some(scalar_bytes(Option::<Scalar>::from(a.invert()).unwrap())) },
            "wide": hex::encode(&wide), "wideReduced": scalar_bytes(reduce(&wide)),
            "reduced48": scalar_bytes(reduce(&wide[..48])),
            "p": point_bytes(p, true), "pUncompressed": point_bytes(p, false),
            "q": point_bytes(q, true), "sum": point_bytes(p + q, true),
            "difference": point_bytes(p - q, true), "double": point_bytes(p + p, true),
            "negative": point_bytes(-p, true), "product": point_bytes(p * b, true)
        }));
        let x = match i {
            0 => FieldElement::ZERO,
            1 => FieldElement::ONE,
            2 => -FieldElement::ONE,
            _ => field_from_digest("field-x", i),
        };
        let y = field_from_digest("field-y", i);
        field_cases.push(json!({
            "x": field_bytes(x), "y": field_bytes(y),
            "add": field_bytes(x + y), "subtract": field_bytes(x - y),
            "multiply": field_bytes(x * y), "square": field_bytes(x.square()),
            "negate": field_bytes(-x),
            "inverse": Option::<FieldElement>::from(x.invert()).map(field_bytes),
            "sqrt": Option::<FieldElement>::from(x.sqrt()).map(field_bytes)
        }));
    }
    let order =
        hex::decode("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551").unwrap();
    let prime =
        hex::decode("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff").unwrap();
    let mut scalar_inputs = vec![
        vec![],
        vec![0; 31],
        vec![0; 32],
        vec![0; 33],
        order.clone(),
        vec![255; 32],
    ];
    let mut order_minus_one = order;
    *order_minus_one.last_mut().unwrap() -= 1;
    scalar_inputs.push(order_minus_one);
    for i in 0..16 {
        scalar_inputs.push(digest("canonical", i));
    }
    let scalar_encodings: Vec<Value> = scalar_inputs
        .iter()
        .map(|bytes| {
            json!({
                "bytes": hex::encode(bytes), "valid": scalar_is_canonical(bytes)
            })
        })
        .collect();

    let mut field_inputs = vec![
        vec![],
        vec![0; 31],
        vec![0; 32],
        vec![0; 33],
        prime.clone(),
        vec![255; 32],
    ];
    let mut prime_minus_one = prime.clone();
    *prime_minus_one.last_mut().unwrap() -= 1;
    field_inputs.push(prime_minus_one);
    for i in 0..16 {
        field_inputs.push(digest("field-canonical", i));
    }
    let field_encodings: Vec<Value> = field_inputs
        .iter()
        .map(|bytes| {
            let valid = if bytes.len() == 32 {
                let array: [u8; 32] = bytes.as_slice().try_into().unwrap();
                bool::from(FieldElement::from_repr(FieldBytes::from(array)).is_some())
            } else {
                false
            };
            json!({ "bytes": hex::encode(bytes), "valid": valid })
        })
        .collect();

    let generator = AffinePoint::GENERATOR.to_encoded_point(false);
    let mut bad_point = generator.as_bytes().to_vec();
    *bad_point.last_mut().unwrap() ^= 1;
    let mut points = vec![
        vec![],
        vec![0],
        vec![0, 0],
        vec![2],
        vec![4; 65],
        bad_point,
        [vec![2], prime.clone()].concat(),
        [vec![3], prime].concat(),
        [vec![6], generator.as_bytes()[1..].to_vec()].concat(),
    ];
    for i in 0..16 {
        let p = AffinePoint::from(ProjectivePoint::GENERATOR * reduce(&digest("point", i)));
        points.push(p.to_encoded_point(true).as_bytes().to_vec());
        points.push(p.to_encoded_point(false).as_bytes().to_vec());
        points.push([vec![2 + (i % 2) as u8], digest("x", i)].concat());
    }
    let point_encodings: Vec<Value> = points
        .iter()
        .map(|bytes| {
            json!({
                "bytes": hex::encode(bytes), "valid": point_is_valid(bytes)
            })
        })
        .collect();
    let fixture = json!({ "cases": cases, "fieldCases": field_cases,
        "scalarEncodings": scalar_encodings, "fieldEncodings": field_encodings,
        "pointEncodings": point_encodings });
    println!("{}", serde_json::to_string_pretty(&fixture).unwrap());
}
