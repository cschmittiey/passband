use minicbor::Decoder;

pub(crate) fn expect_array(
    d: &mut Decoder<'_>,
    expected: u64,
) -> Result<(), minicbor::decode::Error> {
    let p = d.position();
    let actual = d.array()?;
    if actual != Some(expected) {
        return Err(minicbor::decode::Error::message(format!(
            "expected array({expected}), got {actual:?}"
        ))
        .at(p));
    }
    Ok(())
}

pub(crate) fn type_error<T>(message: &str, d: &Decoder<'_>) -> Result<T, minicbor::decode::Error> {
    Err(minicbor::decode::Error::message(message.to_owned()).at(d.position()))
}

macro_rules! array_struct {
    // `=> check` names an inherent `fn check(&self) -> Result<(), DecodeError>`
    // that runs inside `Decode`, so no decode path can skip the invariant.
    ($name:ident { $($field:ident : $ty:ty),+ $(,)? } $(=> $check:ident)?) => {
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name { $(pub $field: $ty),+ }

        impl<C> Encode<C> for $name {
            fn encode<W: minicbor::encode::Write>(
                &self,
                e: &mut Encoder<W>,
                _ctx: &mut C,
            ) -> Result<(), minicbor::encode::Error<W::Error>> {
                array_struct!(@count e; $($field),+);
                $(e.encode(&self.$field)?;)+
                Ok(())
            }
        }

        impl<'b, C> Decode<'b, C> for $name {
            fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
                array_struct!(@expect d; $($field),+);
                let value = Self { $($field: d.decode()?),+ };
                $(value.$check().map_err(crate::DecodeError::into_minicbor)?;)?
                Ok(value)
            }
        }
    };
    (@count $e:ident; $($field:ident),+) => {
        $e.array(<[()]>::len(&[$(array_struct!(@unit $field)),+]) as u64)?;
    };
    (@expect $d:ident; $($field:ident),+) => {
        expect_array($d, <[()]>::len(&[$(array_struct!(@unit $field)),+]) as u64)?;
    };
    (@unit $field:ident) => { () };
}

macro_rules! numeric_enum {
    ($name:ident : $repr:tt { $($variant:ident = $value:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        #[repr($repr)]
        pub enum $name { $($variant = $value),+ }

        impl $name {
            pub const ALL: &[Self] = &[$(Self::$variant),+];

            pub const fn from_discriminant(value: $repr) -> Option<Self> {
                match value { $($value => Some(Self::$variant),)+ _ => None }
            }
        }

        impl<C> Encode<C> for $name {
            fn encode<W: minicbor::encode::Write>(
                &self,
                e: &mut Encoder<W>,
                _ctx: &mut C,
            ) -> Result<(), minicbor::encode::Error<W::Error>> {
                numeric_enum!(@encode e, $repr, *self as $repr)
            }
        }

        impl<'b, C> Decode<'b, C> for $name {
            fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
                let p = d.position();
                let value = numeric_enum!(@decode d, $repr);
                Self::from_discriminant(value).ok_or_else(|| {
                    minicbor::decode::Error::message(concat!("unknown ", stringify!($name))).at(p)
                })
            }
        }
    };
    (@encode $e:ident, u8, $value:expr) => {{ $e.u8($value).map(|_| ()) }};
    (@encode $e:ident, u16, $value:expr) => {{ $e.u16($value).map(|_| ()) }};
    (@decode $d:ident, u8) => { $d.u8()? };
    (@decode $d:ident, u16) => { $d.u16()? };
}

macro_rules! tagged_enum {
    ($name:ident { $($variant:ident $({ $($field:ident : $ty:ty),* })? = $tag:literal),+ $(,)? }) => {
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub enum $name {
            $($variant $({ $($field: $ty),* })?),+
        }

        impl<C> Encode<C> for $name {
            fn encode<W: minicbor::encode::Write>(
                &self,
                e: &mut Encoder<W>,
                _ctx: &mut C,
            ) -> Result<(), minicbor::encode::Error<W::Error>> {
                match self {
                    $(Self::$variant $({ $($field),* })? => {
                        e.array(tagged_enum!(@len $($($field),*)?))?;
                        e.u8($tag)?;
                        $($(tagged_enum!(@field e $field);)*)?
                    }),+
                }
                Ok(())
            }
        }

        impl<'b, C> Decode<'b, C> for $name {
            fn decode(d: &mut Decoder<'b>, _ctx: &mut C) -> Result<Self, minicbor::decode::Error> {
                let p = d.position();
                let len = d.array()?;
                let tag = d.u8()?;
                match tag {
                    $($tag => {
                        tagged_enum!(@check d, len, $($($field),*)?);
                        Ok(Self::$variant $({ $($field: d.decode()?),* })?)
                    }),+
                    _ => Err(minicbor::decode::Error::message(concat!("unknown ", stringify!($name), " tag")).at(p)),
                }
            }
        }
    };
    (@len $($field:ident),*) => { 1 + <[()]>::len(&[$(tagged_enum!(@unit $field)),*]) as u64 };
    (@check $d:ident, $len:ident, $($field:ident),*) => {
        if $len != Some(tagged_enum!(@len $($field),*)) {
            return type_error("invalid tagged array length", $d);
        }
    };
    (@field $e:ident $field:ident) => { $e.encode($field)?; };
    (@unit $field:ident) => { () };
}

/// Canonical CBOR of a definite array of the given values, in order. Used for
/// the signature-absent preimages of RFC 002 §2.5.2.
macro_rules! cbor_array {
    ($($value:expr),+ $(,)?) => {{
        let mut e = minicbor::Encoder::new(Vec::new());
        e.array(<[()]>::len(&[$(cbor_array!(@unit $value)),+]) as u64)
            .expect("Vec writes cannot fail");
        $(e.encode($value).expect("Vec writes cannot fail");)+
        e.into_writer()
    }};
    (@unit $value:expr) => { () };
}

pub(crate) use {array_struct, cbor_array, numeric_enum, tagged_enum};
