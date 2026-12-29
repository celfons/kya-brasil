assert NonAmplification { all p, c: Mandate, q: Query | (subset[p, c] and allows[c, q]) implies allows[p, q] }
check NonAmplification for 5 but 5 Int
assert SubsetTransitive { all a, b, c: Mandate | (subset[a, b] and subset[b, c]) implies subset[a, c] }
check SubsetTransitive for 5 but 5 Int
assert ChainNonAmplification {
  all cr: Credential, chain: seq Mandate, q: Query |
    (chainOk[cr, chain] and allows[chain.last, q]) implies allows[cr.signed, q]
}
check ChainNonAmplification for 4 but 5 Int, 4 seq
assert Cascade { all cr: Credential, chain: seq Mandate, q: Query | no cr.inForce implies not permitted[cr, chain, q] }
check Cascade for 4 but 5 Int, 4 seq
assert IssuanceMatchesVerification {
  all cr: Credential, chain: seq Mandate |
    (some chain and chain.first = cr.signed) implies
      (chainOk[cr, chain] iff (all i: chain.inds - chain.lastIdx | issuable[chain[i], chain[i.add[1]]]))
}
check IssuanceMatchesVerification for 4 but 5 Int, 4 seq
assert IssuedChainNonAmplification {
  all cr: Credential, chain: seq Mandate, q: Query |
    (some chain and chain.first = cr.signed and (all i: chain.inds - chain.lastIdx | issuable[chain[i], chain[i.add[1]]]) and allows[chain.last, q])
      implies allows[cr.signed, q]
}
check IssuedChainNonAmplification for 4 but 5 Int, 4 seq
assert NoPermissionNoIssue { all p, c: Mandate | no p.deleg implies not issuable[p, c] }
check NoPermissionNoIssue for 5 but 5 Int
run ProperDelegation { some cr: Credential, chain: seq Mandate, q: Query | #chain = 3 and chain[1] != chain[0] and permitted[cr, chain, q] } for 4 but 5 Int, 4 seq
