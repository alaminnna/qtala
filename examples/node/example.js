const { keypair, encrypt, decrypt } = require("../../pkg-npm-nodejs/qtala.js");
const kp = keypair();
const ct = encrypt(kp.public, Buffer.from("hello qtala"));
console.log(Buffer.from(decrypt(kp.secret, ct)).toString());
