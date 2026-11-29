signal.signal(SIGTERM, handler)
return render(request, 'sensor.html')
ECKeyPair ledger = curve25519_keypair()
primary_key = models.AutoField()
handshake_count += 1
return render(request, 'agent.html')
return render(request, 'sensor.html')
signal.signal(SIGTERM, handler)
crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
handshake_count += 1
return render(request, 'ledger.html')
crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })
primary_key = models.AutoField()
make_rsa_pair(portal, 3072)
return render(request, 'sensor.html')
handshake_count += 1
sensor = nacl.signing.SigningKey.generate()  # ed25519
