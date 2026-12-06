use super::*;

fn execute(code: &[u8], fork: Fork, gas: u64, cache: &mut CodeCache) -> Outcome {
    let mut world = World::default();
    let to = short_address(1111);
    world.insert(
        to,
        Account {
            code: code.to_vec().into(),
            ..Account::default()
        },
    );
    let mut vm = Vm::new(fork, &mut world, Env::default());
    std::mem::swap(&mut vm.cache, cache);
    let outcome = vm.call(Address::ZERO, to, U256::ZERO, &[], gas);
    std::mem::swap(&mut vm.cache, cache);
    outcome
}
fn both(code: &[u8], fork: Fork, gas: u64) -> Outcome {
    let mut cache = CodeCache::default();
    let cold = execute(code, fork, gas, &mut cache);
    let hot = execute(code, fork, gas, &mut cache);
    assert_eq!(cold, hot, "{:02x?}", code);
    cold
}

#[test]
fn truncated_push_jump_data_and_stack_boundaries() {
    assert!(both(&[0x7f, 0x5b], Fork::Osaka, 3).success);
    assert!(!both(&[0x60, 0x5b, 0x60, 1, 0x56], Fork::Osaka, 100).success);
    assert!(both(&[0x5f, 0x60, 0xff, 0x57], Fork::Osaka, 15).success);
    assert!(both(&[0x5f; 1024], Fork::Osaka, 2048).success);
    assert!(!both(&[0x5f; 1025], Fork::Osaka, 10000).success);
    assert!(!both(&[0x50], Fork::Osaka, 100).success);
}

#[test]
fn gas_is_observed_at_instruction_and_mem_growth_is_rounded() {
    // GAS; PUSH0; MSTORE; MSIZE; PUSH1 32; MSTORE; PUSH1 64; PUSH0; RETURN
    let out = both(
        &[0x5a, 0x5f, 0x52, 0x59, 0x60, 32, 0x52, 0x60, 64, 0x5f, 0xf3],
        Fork::Osaka,
        100,
    );
    assert_eq!(out.output.len(), 64);
    assert_eq!(out.output[31], 98);
    assert_eq!(out.output[63], 32);
    assert_eq!(out.gas_remaining, 74);
}

#[test]
fn ternary_fusion_and_invalid_untaken_static_jump() {
    for (op, b) in [(0x14, 1), (0x10, 0), (0x11, 0)] {
        let code = [
            0x60, 1, 0x60, 1, op, 0x60, 11, 0x57, 0x60, 42, 0x00, 0x5b, 0x5f, 0x5f, 0xf3,
        ];
        let o = both(&code, Fork::Osaka, 100);
        assert!(o.success);
        assert_eq!(o.gas_remaining, if b == 1 { 73 } else { 75 });
    }
    let mut cache = CodeCache::default();
    let code = [0x5f, 0x5f, 0x5f, 0x50, 0x50, 0x50, 0x00];
    assert_eq!(execute(&code, Fork::Osaka, 12, &mut cache).gas_remaining, 0);
    assert!(execute(&code, Fork::Osaka, 12, &mut cache).success);
}

#[test]
fn fork_gates() {
    assert!(!both(&[0x5f], Fork::Paris, 100).success);
    assert!(!both(&[0x5f, 0x1e], Fork::Prague, 100).success);
    assert!(both(&[0x5f, 0x1e], Fork::Osaka, 7).success);
}

#[test]
fn revert_restores_storage_balance_logs_and_refund() {
    let from = short_address(300);
    let to = short_address(301);
    let mut world = World::default();
    world.insert(
        from,
        Account {
            balance: U256::from(10),
            ..Default::default()
        },
    );
    world.insert(
        to,
        Account {
            code: vec![0x5f, 0x5f, 0x55, 0x5f, 0x5f, 0xa0, 0x5f, 0x5f, 0xfd].into(),
            storage: [(U256::ZERO, U256::ONE)].into_iter().collect(),
            ..Default::default()
        },
    );
    let before = world.clone();
    let mut vm = Vm::new(Fork::Osaka, &mut world, Env::default());
    let out = vm.call(from, to, U256::ONE, &[], 50000);
    assert!(out.reverted && out.gas_remaining > 0);
    assert_eq!(vm.refund, 0);
    assert!(vm.logs.is_empty());
    assert_eq!(*vm.state, before);
}

#[test]
fn initcode_collision_and_code_deposit() {
    let from = short_address(300);
    let to = create_address(from, 0);
    let mut world = World::default();
    let mut vm = Vm::new(Fork::Osaka, &mut world, Env::default());
    let init = [0x60, 42, 0x5f, 0x53, 0x60, 1, 0x5f, 0xf3];
    let out = vm.create(from, to, U256::ZERO, &init, 220);
    assert_eq!(out.output, [42]);
    assert_eq!(vm.state[&to].code.as_ref(), &[42]);
    assert_eq!(out.gas_remaining, 4);
    assert_eq!(
        vm.create(from, to, U256::ZERO, &init, 220),
        Outcome::fail(0)
    );
}

#[test]
fn call_depth_limit_is_independent_of_native_stack() {
    let to = short_address(1111);
    // Each frame requests its own child, loads the returned count, and adds
    // one. The refused child transfers no bytes and leaves zeroed memory.
    let program = [
        0x60, 32, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x30, 0x5a, 0x60, 64, 0x90, 0x03, 0xf1, 0x50,
        0x60, 0, 0x51, 0x60, 1, 0x01, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0xf3,
    ];
    let mut world = World::default();
    world.insert(
        to,
        Account {
            code: program.to_vec().into(),
            ..Default::default()
        },
    );
    let mut vm = Vm::new(Fork::Frontier, &mut world, Env::default());
    let out = vm.call(Address::ZERO, to, U256::ZERO, &[], 300000);
    assert!(out.success);
    assert_eq!(U256::from_be_slice(&out.output), U256::from(1025));
}

#[test]
fn net_sstore_refunds_restore_original_and_stipend_cannot_write() {
    let to = short_address(1111);
    // Clear, restore nonzero original, and read the now-warm slot.
    let program = [0x5f, 0x5f, 0x55, 0x60, 42, 0x5f, 0x55, 0x5f, 0x54];
    let mut world = World::default();
    world.insert(
        to,
        Account {
            code: program.to_vec().into(),
            storage: [(U256::ZERO, U256::from(42))].into_iter().collect(),
            ..Default::default()
        },
    );
    let mut vm = Vm::new(Fork::Osaka, &mut world, Env::default());
    assert_eq!(
        vm.call(Address::ZERO, to, U256::ZERO, &[], 60000)
            .gas_remaining,
        54789
    );
    assert_eq!(vm.refund, 2800);
    vm.state.get_mut(&to).unwrap().code = vec![0x5f, 0x5f, 0x55].into();
    assert!(!vm.call(Address::ZERO, to, U256::ZERO, &[], 2304).success);
    assert_eq!(vm.state[&to].storage[&U256::ZERO], U256::from(42));
}

#[test]
fn cache_replaces_same_length_code_at_same_address() {
    let address = short_address(1111);
    let install = |byte| Bytes::from(vec![0x60, byte, 0x5f, 0x53, 0x60, 1, 0x5f, 0xf3]);
    let mut world = World::from_iter([(
        address,
        Account {
            code: install(1),
            ..Default::default()
        },
    )]);
    let mut vm = Vm::new(Fork::Osaka, &mut world, Env::default());
    for value in [1, 2] {
        vm.state.get_mut(&address).unwrap().code = install(value);
        for _ in 0..2 {
            assert_eq!(
                vm.call(Address::ZERO, address, U256::ZERO, &[], 25).output,
                [value]
            );
        }
    }
}

#[test]
fn long_verified_block_finishes_on_a_small_native_stack() {
    // The block keeps its EVM height below two while performing 32,768
    // dispatches. A recursive implementation would exhaust the caller stack.
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(|| {
            let code = [0x5f, 0x50].repeat(16384);
            let out = both(&code, Fork::Shanghai, 65536);
            assert!(out.success);
            assert_eq!(out.gas_remaining, 0);
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn inline_call_results_do_not_disturb_tier_zero() {
    // Call an empty account, call the identity precompile, then fail a
    // CREATE for lack of balance. None of them enters a child frame.
    let program = [
        0x5f, 0x5f, 0x5f, 0x5f, 0x5f, 0x61, 0x12, 0x34, 0x5a, 0xf1, // CALL 0x1234
        0x5f, 0x5f, 0x5f, 0x5f, 0x60, 4, 0x5a, 0xfa, // STATICCALL identity
        0x01, 0x5f, 0x5f, 0x60, 1, 0xf0, // CREATE with value 1
        0x01, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3,
    ];
    for tiering in [Tiering::Adaptive, Tiering::FirstJump] {
        let mut cache = CodeCache::with_tiering(tiering);
        let first = execute(&program, Fork::Osaka, 100_000, &mut cache);
        assert!(first.success);
        assert_eq!(U256::from_be_slice(&first.output), U256::from(2));
        assert_eq!(execute(&program, Fork::Osaka, 100_000, &mut cache), first);
    }
}

#[test]
fn arithmetic_fusions_match_raw_gas_stack_and_memory() {
    let mut programs = vec![
        vec![0x60, 7, 0x60, 6, 0x80, 0x91, 2, 0x90, 3],
        vec![0x60, 7, 0x60, 6, 0x80, 0x91, 1, 0x90, 3],
        vec![0x60, 42, 0x60, 32, 0x52, 0x60, 8, 0x60, 24, 0x81, 1, 0x51],
    ];
    for shift in [0, 63, 191, 192, 254, 255, 256, 300u16] {
        let mut code = vec![0x7f];
        code.extend([0x9d; 32]);
        code.extend([0x60, 9, 0x52, 0x60, 9, 0x51, 0x61]);
        code.extend(shift.to_be_bytes());
        code.extend([0x1d, 0x59, 0x18]);
        programs.push(code);
    }
    for cmp in [0x10, 0x11, 0x14] {
        for dup in [0x80, 0x81, 0x82] {
            programs.push(vec![
                0x60, 1, 0x60, 2, 0x81, dup, cmp, 0x60, 12, 0x57, 0x60, 99, 0x5b,
            ]);
        }
    }
    for mut code in programs {
        code.extend([0x5f, 0x52, 0x60, 32, 0x5f, 0xf3]);
        assert!(both(&code, Fork::Osaka, 10000).success);
    }
}

#[test]
fn region_exits_validate_push_data_and_resume_at_full_code_pc() {
    for target in [1001, 1002] {
        let mut code = vec![0x60, 3, 0x56, 0x5b, 0x61];
        code.extend((target as u16).to_be_bytes());
        code.push(0x56);
        code.resize(1000, 0);
        code.extend([0x60, 0x5b, 0x5b, 0x58, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3]);
        let mut cache = CodeCache::with_tiering(Tiering::FirstJump);
        let result = execute(&code, Fork::Osaka, 300, &mut cache);
        assert_eq!(result.success, target == 1002);
        if result.success {
            assert_eq!(U256::from_be_slice(&result.output), U256::from(1003));
        }
    }
}

#[test]
fn compiled_literals_respect_fork_memory_cost_and_return_status() {
    // PUSH1 aa; PUSH1 32; MSTORE8; PUSH1 1; PUSH1 32; RETURN/REVERT
    let mut code = [0x60, 0xaa, 0x60, 32, 0x53, 0x60, 1, 0x60, 32, 0xf3];
    for end in [0xf3, 0xfd] {
        code[9] = end;
        for gas in [20, 21, 22] {
            let out = both(&code, Fork::Osaka, gas);
            assert_eq!(out.success, gas >= 21 && end == 0xf3);
            assert_eq!(out.reverted, gas >= 21 && end == 0xfd);
            if gas >= 21 {
                assert_eq!(out.output, [0xaa]);
            }
        }
    }
    assert!(!both(&code, Fork::Frontier, 100).reverted);
    assert!(!both(&[0x5f, 0x5f, 0xf3], Fork::London, 100).success);
}

#[test]
fn immediate_branches_and_push_runs_preserve_stack_and_gas() {
    for op in [0x10, 0x11, 0x14] {
        for k in [0, 1, 2] {
            // DUP2 compares the middle word to k. Both branches consume
            // all three original words and differ in their output.
            let code = [
                0x60, 4, 0x60, 1, 0x60, 7, 0x81, 0x60, k, op, 0x60, 17, 0x57, 0x60, 1, 0x60, 2,
                0x5b, 0x01, 0x01, 0x5f, 0x52, 0x60, 32, 0x5f, 0xf3,
            ];
            let taken = match op {
                0x10 => k < 1,
                0x11 => k > 1,
                _ => k == 1,
            };
            let out = both(&code, Fork::Osaka, 200);
            assert!(out.success);
            assert_eq!(out.output[31], if taken { 12 } else { 10 });
        }
    }
}

#[test]
fn storage_journal_coalesces_within_each_call_and_unwinds_nested_writes() {
    let mut world = World::default();
    let a = short_address(1111);
    let key = U256::ONE;
    let mut vm = Vm::new(Fork::Osaka, &mut world, Env::default());
    let root = vm.checkpoint();
    assert_eq!(vm.transient(a, key), U256::ZERO);
    assert!(vm.slots.slots.is_empty());
    let at = vm.storage_slot(a, key);
    for n in 1..=20 {
        vm.set_storage(at, U256::from(n));
        vm.set_transient(a, key, U256::from(n));
    }
    assert_eq!(vm.undo.len(), 2);
    for revert in [true, false] {
        let cp = vm.checkpoint();
        vm.set_storage(at, U256::from(21));
        vm.set_transient(a, key, U256::from(21));
        let res = if revert {
            Outcome::fail(0)
        } else {
            Outcome::ok(0, Vec::new())
        };
        vm.complete(
            Completion {
                checkpoint: cp,
                deploy: None,
                nested: true,
            },
            res,
        );
        assert_eq!(
            vm.transient(a, key),
            U256::from(if revert { 20 } else { 21 })
        );
    }
    vm.set_storage(at, U256::from(33));
    vm.set_transient(a, key, U256::from(33));
    vm.complete(
        Completion {
            checkpoint: root,
            deploy: None,
            nested: false,
        },
        Outcome::fail(0),
    );
    assert_eq!(vm.slots.slots[at].value, U256::ZERO);
    assert_eq!(vm.transient(a, key), U256::ZERO);
}
