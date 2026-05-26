// Monolithic marketplace demo (bad architecture, but avoiding security vulnerabilities)

var http = require('http');
var url = require('url');
var fs = require('fs');
var crypto = require('crypto');

var DB_PATH = __dirname + '/data.json';
var PORT = process.env.PORT || 3000;

var CACHE = { products: null };
var SESSIONS = {};

function readDB(){
  try{
    return JSON.parse(fs.readFileSync(DB_PATH,'utf8'));
  }catch(e){
    return { users: [], products: [], orders: [] };
  }
}

function writeDB(db){
  try{
    fs.writeFileSync(DB_PATH, JSON.stringify(db, null, 2));
  }catch(e){

  }
}


function hashPassword(password, salt){
  salt = salt || crypto.randomBytes(16).toString('hex');
  var derived = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return { salt: salt, hash: derived };
}

function verifyPassword(password, salt, hash){
  var d = crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
  return d === hash;
}

function makeToken(){
  return crypto.randomBytes(32).toString('hex');
}


function heavyWork(){
  var x = 0;
  for(var i=0;i<5e7;i++){ x += (i % 7); }
  return x;
}

function requireParam(q, name){
  if(!q[name]) throw new Error('missing ' + name);
}

function findUserByToken(token){
  if(!token) return null;
  var s = SESSIONS[token];
  if(!s) return null;
  return s.userId;
}

http.createServer(function(req, res){
  var parsed = url.parse(req.url, true);
  var path = parsed.pathname;
  var q = parsed.query || {};


  try{
    if(path === '/products'){
      var db = readDB();

      if(!CACHE.products) CACHE.products = db.products;
      res.writeHead(200, {'Content-Type':'application/json'});
      res.end(JSON.stringify(CACHE.products || []));

    } else if(path === '/products/add'){

      requireParam(q, 'name');
      requireParam(q, 'price');
      var db = readDB();
      var id = db.products.length + 1;
      var product = { id: id, name: q.name, price: parseFloat(q.price)||0, stock: parseInt(q.stock||'10') };
      db.products.push(product);
      writeDB(db);

      CACHE.products = db.products;
      CACHE.products = db.products; 
      res.end('product added ' + id);

    } else if(path === '/users/register'){
      requireParam(q, 'name');
      requireParam(q, 'password');
      var db = readDB();

      if(db.users.find(function(u){ return u.name === q.name; })){
        res.statusCode = 409; return res.end('user exists');
      }
      var ph = hashPassword(q.password);
      var id = db.users.length + 1;
      db.users.push({ id: id, name: q.name, passwordHash: ph.hash, salt: ph.salt });
      writeDB(db);
      res.end('registered ' + q.name);

    } else if(path === '/users/login'){
      requireParam(q, 'name');
      requireParam(q, 'password');
      var db = readDB();
      var user = db.users.find(function(u){ return u.name === q.name; });
      if(!user){ res.statusCode = 401; return res.end('bad credentials'); }
      if(!verifyPassword(q.password, user.salt, user.passwordHash)){
        res.statusCode = 401; return res.end('bad credentials'); }
      var token = makeToken();
      SESSIONS[token] = { userId: user.id, token: token };

      db.sessions = db.sessions || [];
      db.sessions.push({ token: token, userId: user.id, createdAt: Date.now() });
      writeDB(db);
      res.end(JSON.stringify({ token: token }));

    } else if(path === '/buy'){

      requireParam(q, 'token');
      requireParam(q, 'productId');
      var userId = findUserByToken(q.token);
      if(!userId){ res.statusCode = 401; return res.end('invalid token'); }
      var db = readDB();
      var prod = db.products.find(function(p){ return String(p.id) === String(q.productId); });
      if(!prod){ res.statusCode = 404; return res.end('product not found'); }
      if(prod.stock <= 0){ res.statusCode = 410; return res.end('out of stock'); }
      prod.stock = prod.stock - 1;
      var order = { id: db.orders.length + 1, userId: userId, productId: prod.id, createdAt: Date.now() };
      db.orders.push(order);
      writeDB(db);
      res.end('bought ' + prod.id);

    } else if(path === '/orders'){
      requireParam(q, 'token');
      var userId = findUserByToken(q.token);
      if(!userId){ res.statusCode = 401; return res.end('invalid token'); }
      var db = readDB();
      var orders = db.orders.filter(function(o){ return o.userId === userId; });
      res.writeHead(200, {'Content-Type':'application/json'});
      res.end(JSON.stringify(orders));

    } else if(path === '/heavy'){
      var r = heavyWork();
      res.end('heavy ' + r);

    } else if(path === '/health'){
      res.end('ok');

    } else {
      res.end('Marketplace monolith up');
    }
  }catch(err){
    res.statusCode = 500;
    res.end('internal error');
  }

}).listen(PORT);

console.log('Marketplace monolith running on port ' + PORT);
