"""Local-only, read-only unless --writes is specified SIMP Light integration test. Requires asyncua 2.2."""
import asyncio,json,logging,struct,sys,time
from pathlib import Path
from asyncua import Server,ua
from asyncua.common.callback import CallbackType
logging.basicConfig(level=logging.WARNING)
state=Path(sys.argv[1])
writable='--writes' in sys.argv
values=(1234,5678,42.75)
if (state/'values.json').exists():
    a,b,c=json.loads((state/'values.json').read_text(encoding='utf-8-sig'))
    if type(a)==type(b)==int and 0<=a<=65535 and 0<=b<=65535 and 0<=c<=100:
        values=(a,b,float(c))
def log(message):
    print(time.strftime('%Y-%m-%d %H:%M:%S'),message,flush=True)
async def modbus(reader,writer):
    global values
    try:
        while True:
            header=await asyncio.wait_for(reader.readexactly(7),30)
            tid,protocol,size,unit=struct.unpack('>HHHB',header)
            if protocol or not 2<=size<=254:break
            data=await reader.readexactly(size-1)
            function=data[0]
            response=bytes([function|128,1])
            if function==3 and len(data)==5 and unit==17:
                address,count=struct.unpack('>HH',data[1:])
                if 1<=count<=2 and 100<=address and address+count<=102:
                    words=values[address-100:address-100+count]
                    response=bytes([3,2*count])+struct.pack('>'+'H'*count,*words)
                    log(f'Modbus TCP station={unit} FC03 address={address} count={count} values={words}')
                else:response=b'\x83\x02'
            elif writable and unit==17 and function in (6,16):
                response=bytes([function|128,3])
                if (function==6 and len(data)==5) or (function==16 and len(data)>=8 and len(data)==6+data[5]):
                    addr,n=struct.unpack('>HH',data[1:5])
                    count=1 if function==6 else n
                    payload=data[3:] if function==6 else data[6:]
                    if 1<=count<=2 and len(payload)==2*count and 100<=addr and addr+count<=102:
                        incoming=struct.unpack('>'+'H'*count,payload)
                        updated=list(values)
                        updated[addr-100:addr-100+count]=incoming
                        values=tuple(updated)
                        response=data[:5]
                        log(f'WRITE Modbus TCP peer={writer.get_extra_info("peername")} station=17 FC{function:02} address={addr} values={incoming} stored={values[:2]}')
                    else:response=bytes([function|128,2])
            else:log(f'Rejected unit={unit} function={function}')
            writer.write(struct.pack('>HHHB',tid,0,len(response)+1,unit)+response)
            await writer.drain()
    except (asyncio.IncompleteReadError,ConnectionError,TimeoutError):pass
    finally:writer.close()
async def main():
    global values
    s=Server()
    await s.init()
    s.set_endpoint('opc.tcp://127.0.0.1:48661/MCP/')
    s.set_server_name('MCP Local Lab')
    s.set_security_policy([ua.SecurityPolicyType.NoSecurity])
    s.set_identity_tokens([ua.AnonymousIdentityToken])
    idx=await s.register_namespace('urn:simplight:test:mcp')
    assert idx==2
    folder=await s.nodes.objects.add_folder(ua.NodeId('Lab',idx),ua.QualifiedName('MCP_Lab',idx))
    v=await folder.add_variable(ua.NodeId('Lab.Value',idx),ua.QualifiedName('TestValue',idx),values[2])
    if writable:await v.set_writable()
    async def notify(event,*args):
        global values
        req=getattr(event,'request_params',None)
        if isinstance(req,ua.WriteParameters) and event.is_external:
            for item,status in zip(req.NodesToWrite,event.response_params):
                if item.NodeId==v.nodeid:
                    actual=await v.read_value()
                    values=(*values[:2],actual)
                    log(f'WRITE OPC UA ns=2;s=Lab.Value requested={item.Value.Value.Value} status={status.name} stored={actual}')
            return
        if 'Lab.Value' in str(req):
            log('OPC UA ns=2;s=Lab.Value '+type(req).__name__+' value='+str(values[2]))
    for ev in [CallbackType.ItemSubscriptionCreated,CallbackType.PostRead,CallbackType.PostWrite]:
        s.subscribe_server_callback(ev,notify)
    mb=await asyncio.start_server(modbus,'127.0.0.1',15020)
    async with mb,s:
        log('READY '+str(values)+' writable='+str(writable))
        last=(state/'values.json').stat().st_mtime_ns if (state/'values.json').exists() else 0
        for _ in range(18000):
            await asyncio.sleep(.2)
            if (state/'stop').exists(): break
            try:
                stamp=(state/'values.json').stat().st_mtime_ns
                if stamp==last:continue
                a,b,c=json.loads((state/'values.json').read_text(encoding='utf-8-sig'))
                last=stamp
                if type(a)==type(b)==int and 0<=a<=65535 and 0<=b<=65535 and 0<=c<=100 and (a,b,c)!=values:
                    values=(a,b,float(c))
                    await v.write_value(float(c))
                    log('SET '+str(values))
            except (OSError,ValueError,TypeError):pass
            await asyncio.sleep(.2)
        mb.close()
        mb.close_clients()
    log('STOP')
asyncio.run(main())
