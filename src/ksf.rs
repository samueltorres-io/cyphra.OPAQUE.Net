use crate::Error;
use argon2::{Algorithm, Argon2, ParamsBuilder, Version};
#[allow(deprecated)]
use generic_array::{ArrayLength, GenericArray};
use opaque_ke::errors::InternalError;
use opaque_ke::ksf::Ksf;
use zeroize::Zeroize;

const RFC_DRAFT_MEMORY_KIB: u32 = 1 << 21;
pub(crate) const MIN_CUSTOM_MEMORY_KIB: u32 = 64 * 1024;
pub(crate) const MAX_CUSTOM_MEMORY_KIB: u32 = 256 * 1024;
pub(crate) const MAX_CUSTOM_ITERATIONS: u32 = 10;
pub(crate) const MAX_CUSTOM_PARALLELISM: u32 = 16;

#[derive(Default)]
pub struct CustomKsf {
    pub argon: Argon2<'static>,
}

#[derive(Debug)]
pub enum KeyStretchingFunctionConfig {
    RfcDraftRecommended,
    MemoryConstrained,
    Custom {
        iterations: u32,
        memory: u32,
        parallelism: u32,
    },
}

pub(crate) fn allocate_blocks(count: usize) -> Result<Vec<argon2::Block>, InternalError> {
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(count)
        .map_err(|_| InternalError::KsfError)?;
    blocks.resize(count, argon2::Block::default());
    Ok(blocks)
}

#[allow(deprecated)]
impl Ksf for CustomKsf {
    fn hash<L: ArrayLength<u8>>(
        &self,
        mut input: GenericArray<u8, L>,
    ) -> Result<GenericArray<u8, L>, InternalError> {
        let mut output = GenericArray::default();
        let result = allocate_blocks(self.argon.params().block_count()).and_then(|mut memory| {
            let hashed = self.argon.hash_password_into_with_memory(
                &input,
                &[0; argon2::RECOMMENDED_SALT_LEN],
                &mut output,
                &mut memory,
            );
            memory.zeroize();
            hashed.map_err(|_| InternalError::KsfError)
        });
        input.as_mut_slice().zeroize();
        result.map(|()| output)
    }
}

fn build_argon2_ksf(t_cost: u32, m_cost: u32, parallelism: u32) -> Result<CustomKsf, Error> {
    let params = ParamsBuilder::new()
        .t_cost(t_cost)
        .m_cost(m_cost)
        .p_cost(parallelism)
        .build()
        .map_err(|_| Error)?;
    Ok(CustomKsf {
        argon: Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
    })
}

pub(crate) fn get_custom_ksf(ksf_config: KeyStretchingFunctionConfig) -> Result<CustomKsf, Error> {
    match ksf_config {
        KeyStretchingFunctionConfig::RfcDraftRecommended => {
            build_argon2_ksf(1, RFC_DRAFT_MEMORY_KIB, 4)
        }
        KeyStretchingFunctionConfig::MemoryConstrained => build_argon2_ksf(3, u32::pow(2, 16), 4),
        KeyStretchingFunctionConfig::Custom {
            iterations,
            memory,
            parallelism,
        } => {
            if !(1..=MAX_CUSTOM_ITERATIONS).contains(&iterations)
                || !(MIN_CUSTOM_MEMORY_KIB..=MAX_CUSTOM_MEMORY_KIB).contains(&memory)
                || !(1..=MAX_CUSTOM_PARALLELISM).contains(&parallelism)
            {
                return Err(Error);
            }
            build_argon2_ksf(iterations, memory, parallelism)
        }
    }
}

pub(crate) fn try_create_ksf_config(
    kind: i32,
    iterations: u32,
    memory: u32,
    parallelism: u32,
) -> Result<KeyStretchingFunctionConfig, Error> {
    match kind {
        0 => Ok(KeyStretchingFunctionConfig::RfcDraftRecommended),
        1 => Ok(KeyStretchingFunctionConfig::MemoryConstrained),
        2 => Ok(KeyStretchingFunctionConfig::Custom {
            iterations,
            memory,
            parallelism,
        }),
        _ => Err(Error),
    }
}
