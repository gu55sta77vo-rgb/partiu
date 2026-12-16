async function forgotPassword(){
  const email = prompt("Digite o e-mail cadastrado na sua conta PARTIU:");
  if(!email) return;

  try{
    const result = await api("/api/forgot-password",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({email:email.trim()})
    });
    alert(result.message);
  }catch(e){
    alert(e.message);
  }
}

async function resetPassword(){
  const params = new URLSearchParams(location.search);
  const token = params.get("reset");
  if(!token) return false;

  const password = prompt("Digite sua nova senha (mínimo 8 caracteres):");
  if(!password) return true;

  const confirmPassword = prompt("Digite novamente sua nova senha:");
  if(password !== confirmPassword){
    alert("As senhas não são iguais.");
    return true;
  }

  try{
    const result = await api("/api/reset-password",{
      method:"POST",
      headers:{"Content-Type":"application/json"},
      body:JSON.stringify({token,password})
    });
    alert(result.message);
    history.replaceState(null,"",location.pathname);
    showEntry("login");
  }catch(e){
    alert(e.message);
  }
  return true;
}
