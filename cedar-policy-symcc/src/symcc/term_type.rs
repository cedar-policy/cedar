/*
 * Copyright Cedar Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

//! Definitions of term types.

use super::arc_ord::ArcOrd;
use cedar_policy_core::validator::types::{AttributeType, Attributes, OpenTag, Type};
use smol_str::SmolStr;

use super::result::CompileError;

use super::{entity_tag::EntityTag, type_abbrevs::*};
use std::collections::BTreeMap;

/// Types of the intermediate [`super::term::Term`] representation.
//  Note: The declaration order of variants for this enum affects the derived definitions of `Ord`
//  and `PartialOrd` which must be consistent with the Lean (which is not alphabetically ordered).
#[derive(Clone, Debug, PartialEq, Eq, Ord, PartialOrd)]
#[expect(missing_docs, reason = "fields are self explanatory")]
pub enum TermType {
    /// Option type
    Option { ty: ArcOrd<TermType> },
    /// Bitvec type
    Bitvec { n: Width },
    /// Bool type
    Bool,
    /// Entity type
    Entity { ety: EntityType },
    /// Extension type
    Ext { xty: ExtType },
    /// String type
    String,
    /// Record type
    Record {
        rty: ArcOrd<BTreeMap<Attr, TermType>>,
    },
    /// (Finite) set type
    Set { ty: ArcOrd<TermType> },
}

impl TermType {
    /// Constructs a set type with the given element type.
    ///
    /// No corresponding Lean function; convenience constructor used in Rust.
    pub fn set_of(ty: TermType) -> Self {
        Self::Set {
            ty: ArcOrd::new(ty),
        }
    }

    /// Constructs an option type with the given inner type.
    ///
    /// No corresponding Lean function; convenience constructor used in Rust.
    pub fn option_of(ty: TermType) -> Self {
        Self::Option {
            ty: ArcOrd::new(ty),
        }
    }

    /// Returns the type of tag keys in the symbolic representation of tags.
    pub fn tag_for(ety: EntityType) -> Self {
        Self::Record {
            rty: ArcOrd::new(EntityTag::mk(TermType::Entity { ety }, TermType::String).0),
        }
    }

    /// Checks if the term type is a primitive type (i.e., not set or record).
    pub fn is_prim_type(&self) -> bool {
        matches!(
            self,
            TermType::Bool
                | TermType::Bitvec { .. }
                | TermType::String
                | TermType::Entity { .. }
                | TermType::Ext { .. }
        )
    }

    /// Checks if the term type is an entity type.
    pub fn is_entity_type(&self) -> bool {
        matches!(self, TermType::Entity { .. })
    }

    /// Checks if the term type is a record type.
    pub fn is_record_type(&self) -> bool {
        matches!(self, TermType::Record { .. })
    }

    /// Checks if the term type is an option type.
    pub fn is_option_type(&self) -> bool {
        matches!(self, TermType::Option { .. })
    }

    /// Checks if the term type is an entity type wrapped in an option type.
    pub fn is_option_entity_type(&self) -> bool {
        matches!(self, TermType::Option { ty, .. } if ty.is_entity_type())
    }

    /// Converts a Cedar [`Type`] into a [`TermType`].
    pub fn of_type(ty: &Type) -> Result<Self, CompileError> {
        use cedar_policy_core::validator::types::{BoolType, EntityKind};
        match ty {
            Type::Bool(BoolType::AnyBool) => Ok(TermType::Bool),
            // Note: These cases are unreachable, but the Lean model treats them
            // as `AnyBool` while we choose to error in this implementation.
            Type::Bool(BoolType::True | BoolType::False) => Err(CompileError::UnsupportedFeature(
                "singleton Bool type is not supported".into(),
            )),
            Type::Long => Ok(TermType::Bitvec { n: SIXTY_FOUR }),
            Type::String => Ok(TermType::String),
            Type::Entity(entity_kind) => match entity_kind {
                EntityKind::AnyEntity => Err(CompileError::UnsupportedFeature(
                    "AnyEntity is not supported".into(),
                )),
                EntityKind::Entity(entity_lub) => match entity_lub.get_single_entity() {
                    Some(name) => Ok(TermType::Entity {
                        ety: core_entity_type_into_entity_type(name).clone(),
                    }),
                    None => Err(CompileError::UnsupportedFeature(
                        "EntityLUB has multiple elements".into(),
                    )),
                },
            },
            Type::ExtensionType { name } => match name.basename().to_string().as_str() {
                "ipaddr" => Ok(TermType::Ext {
                    xty: ExtType::IpAddr,
                }),
                "decimal" => Ok(TermType::Ext {
                    xty: ExtType::Decimal,
                }),
                "datetime" => Ok(TermType::Ext {
                    xty: ExtType::DateTime,
                }),
                "duration" => Ok(TermType::Ext {
                    xty: ExtType::Duration,
                }),
                #[cfg(feature = "uint256")]
                "uint256" => Ok(TermType::Ext {
                    xty: ExtType::Uint256,
                }),
                name => Err(CompileError::UnsupportedFeature(format!(
                    "unsupported extension {name}"
                ))),
            },
            Type::Set { element_type } => match element_type {
                Some(element_type) => Ok(TermType::set_of(Self::of_type(element_type)?)),
                None => Err(CompileError::UnsupportedFeature(
                    "empty set type is unsupported".into(),
                )),
            },
            Type::Record {
                attrs,
                open_attributes,
            } => {
                if *open_attributes == OpenTag::ClosedAttributes {
                    Ok(TermType::Record {
                        rty: ArcOrd::new(Self::of_record_type(attrs)?),
                    })
                } else {
                    // Attributes should be closed
                    Err(CompileError::UnsupportedFeature(
                        "unsupported open attributes".into(),
                    ))
                }
            }
            Type::Never => Err(CompileError::UnsupportedFeature(
                "never type is not supported".into(),
            )),
        }
    }

    fn of_record_type(attrs: &Attributes) -> Result<BTreeMap<SmolStr, TermType>, CompileError> {
        attrs
            .iter()
            .map(|(k, v)| Ok((k.clone(), Self::of_qualified_type(v)?)))
            .collect::<Result<_, CompileError>>()
    }

    fn of_qualified_type(qty: &AttributeType) -> Result<TermType, CompileError> {
        let vt = Self::of_type(&qty.attr_type)?;
        Ok(if qty.is_required {
            vt
        } else {
            TermType::option_of(vt)
        })
    }
}
