use super::*;

#[test]
fn rejects_unsafe_custom_ksf_parameters() {
    assert!(get_custom_ksf(custom_ksf(0, MIN_CUSTOM_MEMORY_KIB, 1)).is_err());
    assert!(get_custom_ksf(custom_ksf(1, MIN_CUSTOM_MEMORY_KIB - 1, 1)).is_err());
    assert!(get_custom_ksf(custom_ksf(1, MAX_CUSTOM_MEMORY_KIB + 1, 1)).is_err());
    assert!(get_custom_ksf(custom_ksf(1, MIN_CUSTOM_MEMORY_KIB, 0)).is_err());
    assert!(get_custom_ksf(custom_ksf(
        1,
        MIN_CUSTOM_MEMORY_KIB,
        MAX_CUSTOM_PARALLELISM + 1
    ))
    .is_err());
}

#[test]
fn accepts_bounded_custom_ksf_parameters() {
    assert!(get_custom_ksf(custom_ksf(1, MIN_CUSTOM_MEMORY_KIB, 1)).is_ok());
    assert!(get_custom_ksf(custom_ksf(
        MAX_CUSTOM_ITERATIONS,
        MAX_CUSTOM_MEMORY_KIB,
        MAX_CUSTOM_PARALLELISM,
    ))
    .is_ok());
}

#[test]
fn named_ksf_profiles_build_and_unknown_profile_is_rejected() {
    let rfc = get_custom_ksf(KeyStretchingFunctionConfig::RfcDraftRecommended)
        .ok()
        .unwrap();
    assert_eq!(rfc.argon.params().m_cost(), 1 << 21);
    assert_eq!(rfc.argon.params().t_cost(), 1);
    assert_eq!(rfc.argon.params().p_cost(), 4);
    assert!(get_custom_ksf(KeyStretchingFunctionConfig::MemoryConstrained).is_ok());

    assert!(try_create_ksf_config(3, 0, 0, 0).is_err());
    assert!(try_create_ksf_config(-1, 0, 0, 0).is_err());
    let custom = try_create_ksf_config(2, 0, 0, 0).ok().unwrap();
    assert!(get_custom_ksf(custom).is_err());
}

#[test]
fn argon2_memory_that_cannot_be_allocated_is_an_error_not_an_abort() {
    assert_eq!(allocate_blocks(8).ok().unwrap().len(), 8);
    assert!(allocate_blocks(usize::MAX).is_err());
}
