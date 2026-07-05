Task 3.1

a)
event 1 - http login, confidentiality broken since its plain http,
anyone can see it. passive attack, just watching so far.

event 2 - attacker grabs credentials, confidentiality again, this is
sniffing, still passive.

event 3 - replays session token, integrity broken now, system thinks
copied token is real. this is replay attack, active since attacker is
injecting something.

event 4 - changes marks record, integrity broken, active attack,
straight up unauthorized change.

b)
grabbing credentials is passive. attacker just listening, not changing
or blocking anything, victim doesnt even know its happening right now.

Task 3.2

a)
add totp 2fa - app on phone gives a 6 digit code that changes every 30
sec. after password, student enters this too. makes it harder for
attacker since even with stolen password they still need the actual
phone to get a valid code.

b)
admin gets only the 3 things said - read only student records, write on
enrollment. financial records access denied completely, not part of the
role. so - select only on student records, insert/update only on
enrollment, zero access on financial stuff.
if this account gets hacked - attacker can only read students and touch
enrollment, cant get financial data at all since it was never allowed.
damage stays small.

c)
hashing is right here. encryption (symmetric or asymmetric) is meant to
be reversible/secret, someone with the key could re-encrypt tampered
data and it would still work fine, doesnt prove nothing changed.
hashing gives fixed length output, changes completely if even one bit
changes, cant reverse it, so its built for catching changes not hiding
data.
how to use it - when marks record written, hash the fields (sha256),
store hash with it. when displaying later, recompute hash, compare - if
different, something got changed outside normal flow.

d)
hashing proves not changed but not who made it, since anyone with the
hash function gets same output. non repudiation means someone cant deny
doing something. need asymmetric crypto for that - only a signature
made with private key (that one person has) proves who did it, anyone
can check with public key but only key holder could sign it. shared hash
doesnt prove that.
in sars - instructor who finalizes marks holds private key, student
portal holds public key to check. if private key leaks, attacker can
fake marks that look real from that instructor, old signatures become
untrustworthy too, key needs revoking and new one made.

Task 3.3 - RSA

a) p=5 q=11
n = 5*11 = 55
phi = 4*10 = 40
pick e coprime to 40 - e=3
find d - 3d mod 40 = 1, try 3*27=81, 81mod40=1, so d=27
public (3,55) private (27,55)

b) encrypt m=3
c = 3^3 mod 55 = 27 mod 55 = 27

c) decrypt c=27
m = 27^27 mod 55
27^1=27
27^2 mod55=729mod55=14
27^4 mod55=14^2=196mod55=31
27^8 mod55=31^2=961mod55=26
27^16 mod55=26^2=676mod55=16
27=16+8+2+1
27^27 mod55 = 16*26*14*27 mod55
16*26=416 mod55=31
31*14=434 mod55=49
49*27=1323 mod55=3
m=3, matches original, correct

d) rsa security relies on multiplying two big primes being easy but
factoring the result back into those primes being really hard once
theyre big. public key alone isnt enough to get d, need phi(n) for that
which needs factoring n first, no fast way to factor so no fast way to
get d.

Task 3.4 - Diffie Hellman

p=23 a=5

a) alice a=6
A = 5^6 mod23
5^2=25mod23=2, 5^4=4, 5^6=4*2=8
A=8

b) bob b=15
B = 5^15 mod23
5^1=5 5^2=2 5^4=4 5^8=16
15=8+4+2+1
5^15=16*4*2*5 mod23
16*4=64mod23=18
18*2=36mod23=13
13*5=65mod23=19
B=19

c) shared key
alice side K=19^6 mod23
19 is like -4 mod23, so (-4)^6=4^6
4^2=16 4^3=18 4^6=18^2=324mod23=2
K=2

bob side K=8^15 mod23
8=2^3 so 8^15=2^45
2^11mod23=1
2^45=(2^11)^4*2=1*2=2
K=2 both match

d) attacker seeing p,a,A,B cant get K easily since theyd need to solve
discrete log - getting a from A=a^a mod p is hard for big p even though
going the other way is easy. vulnerability without authentication is man
in the middle - attacker swaps own values with both sides separately,
gets two shared keys, relays everything without either side knowing.

Task 3.5

a) tls handshake 4 steps
1. client hello - browser sends versions, ciphers, random value
2. server hello + cert - server sends chosen cipher, its random value,
   cert with public key, browser checks against trusted CA
3. key exchange - both sides use ecdhe to get shared secret, make
   session keys from it without secret going over network
4. finished messages - both sides confirm with encrypted finished
   message
end result - shared session key plus trust in server identity

b) firewall on 80/443 only stops direct attacks on other ports, like
someone trying to hit a db port straight up that shouldnt be exposed.
ids catches stuff coming through allowed ports that looks bad in content,
like sql injection sent as normal https traffic, firewall wouldnt catch
that since it only checks port/ip not content.

c) four hardening steps
1. turn off services not needed (ftp telnet etc)
2. rename/disable default root login, use named accounts with sudo
3. auto install security patches
4. host firewall default deny, only open 80/443 and ssh from specific ip

d) tls1.3 vs 1.2
1. fewer round trips - 1.3 does handshake in 1 trip vs 1.2's 2, old
   insecure steps removed. helps performance, faster setup, matters with
   50k people connecting at once
2. forward secrecy required - 1.3 forces new key exchange every time so
   unique session key per connection, even if server key leaks later old
   sessions still cant be read. 1.2 allowed static rsa which doesnt have
   this. improves security since future leak doesnt expose old traffic