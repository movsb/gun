package dns

import (
	"fmt"
	"iter"
	"log"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
	"github.com/movsb/gun/pkg/utils"
	"github.com/phuslu/lru"
	"go4.org/netipx"
)

// 考虑用 https://github.com/phuslu/fastdns 代替 miekg/dns。

// 一个基于内存的DNS服务器。
//
// 这里面的大部分数据库结构都没有加锁，
// 所以只能一次性初始化完成，不能运行时修改。
type Server struct {
	srv *dns.Server
	mux *dns.ServeMux

	// 国外走TCP。
	tcp *dns.Client
	// 国内走UDP。
	udp *dns.Client

	// 国内上游与国外上游。
	chinaUpstream  string
	bannedUpstream string

	// 没有加最后的 . 的域名后缀列表。
	chinaDomainsSuffixes map[string]struct{}
	bannedDomainSuffixes map[string]struct{}

	// 中国路由段（IPv4 & IPv6）
	chinaRoutes *netipx.IPSet

	// 被屏蔽的完整域名。
	blockedDomains map[string]struct{}

	whiteSet4, blackSet4 string
	whiteSet6, blackSet6 string

	// 基于内存的缓存。
	cache *lru.TTLCache[cacheKey, cacheValue]

	// 是否丢弃IPv6查询结果。
	dropIPv6Records bool
}

type cacheKey struct {
	name  string
	typ   dns.Type
	class dns.Class
}

type cacheValue struct {
	msg *dns.Msg
}

func NewServer(port int,
	chinaUpstream, bannedUpstream string,
	chinaDomains, bannedDomains []string,
	chinaRoutes []string, blockedDomains []string,
	whiteSet4, blackSet4, whiteSet6, blackSet6 string,
) *Server {
	addPort := func(s string, port uint16) string {
		_, _, err := net.SplitHostPort(s)
		if err == nil {
			return s
		}
		return net.JoinHostPort(s, fmt.Sprint(port))
	}

	s := &Server{
		mux:   dns.NewServeMux(),
		cache: lru.NewTTLCache[cacheKey, cacheValue](1024),

		chinaUpstream:  addPort(chinaUpstream, 53),
		bannedUpstream: addPort(bannedUpstream, 53),

		chinaDomainsSuffixes: map[string]struct{}{},
		bannedDomainSuffixes: map[string]struct{}{},
		blockedDomains:       map[string]struct{}{},
		chinaRoutes:          &netipx.IPSet{},

		whiteSet4: whiteSet4,
		blackSet4: blackSet4,
		whiteSet6: whiteSet6,
		blackSet6: blackSet6,

		// IPv6 测试不完整，先全部丢了。
		dropIPv6Records: true,
	}

	// 需要绑定到所有接口才能接受来自 --redirect --to-ports 的请求。
	// 否则可能表现为：能收到路由器本身的DNS请求、收不到局域网其它主机的请求。
	s.srv = &dns.Server{
		Net:     `udp4`,
		Addr:    fmt.Sprintf(`0.0.0.0:%d`, port),
		Handler: s.mux,
	}
	s.tcp = &dns.Client{
		Net: `tcp`,
	}
	s.udp = &dns.Client{
		Net: `udp`,
	}
	s.mux.HandleFunc(`.`, s.handleCached)

	for _, d := range chinaDomains {
		s.chinaDomainsSuffixes[d] = struct{}{}
	}
	for _, d := range bannedDomains {
		s.bannedDomainSuffixes[d] = struct{}{}
	}
	for _, d := range blockedDomains {
		s.blockedDomains[d] = struct{}{}
	}

	ipSetBuilder := netipx.IPSetBuilder{}
	for _, r := range chinaRoutes {
		if strings.IndexByte(r, '/') < 0 {
			ip := netip.MustParseAddr(r)
			ipSetBuilder.Add(ip)
		} else {
			prefix := netip.MustParsePrefix(r)
			ipSetBuilder.AddPrefix(prefix)
		}
	}
	s.chinaRoutes = utils.Must1(ipSetBuilder.IPSet())

	return s
}

func (s *Server) ListenAndServe() error {
	return s.srv.ListenAndServe()
}

func (s *Server) handleCached(w dns.ResponseWriter, r *dns.Msg) {
	if len(r.Question) != 1 {
		log.Println(`查询问题多于一个，未处理的请求`, r)
		s.handleFallback(w, r)
		return
	}
	q := r.Question[0]
	key := cacheKey{
		name:  q.Name,
		typ:   dns.Type(q.Qtype),
		class: dns.Class(q.Qclass),
	}
	val, _, found := s.cache.Peek(key)
	if found {
		rsp := val.msg.Copy()
		rsp.Id = r.Id
		s.writeMessage(w, rsp)
		log.Println(`使用缓存：`, key.typ.String(), key.name)
		return
	}

	// 优化：这里尚没有加锁，可能重复查询一个域名多次，然后缓存。
	s.handle(w, r)
}

func (s *Server) handle(w dns.ResponseWriter, r *dns.Msg) {
	// 先检查是否处于屏蔽列表中。
	if s.handleBlocked(w, r) {
		return
	}

	q := r.Question[0]
	if q.Qclass == dns.ClassINET {
		if q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA {
			// 被查询的域名被会拆成后缀依次检测。
			for suffix := range split(q.Name) {
				_, inChina := s.chinaDomainsSuffixes[suffix]
				if inChina {
					s.handleChina(w, r)
					return
				}
				_, banned := s.bannedDomainSuffixes[suffix]
				if banned {
					s.handleBanned(w, r)
					return
				}
			}
			// 查询了一个既不在国内也不在国外列表内的域名。
			// 分别向两个服务器查询，如果中国服务器返回的IP在路由范围内，
			// 则使用中国的，否则使用外国的。
			s.handleDetect(w, r)
			return
		}
	}

	s.handleFallback(w, r)
}

func (s *Server) handleBlocked(w dns.ResponseWriter, r *dns.Msg) bool {
	q := r.Question[0]
	d := strings.TrimSuffix(q.Name, `.`)
	if _, ok := s.blockedDomains[d]; !ok {
		return false
	}
	msg := dns.Msg{}
	msg.SetRcode(r, dns.RcodeNameError)
	s.writeMessage(w, &msg)
	log.Println(`屏蔽了域名访问：`, d)
	return true
}

func (s *Server) handleChina(w dns.ResponseWriter, r *dns.Msg) {
	log.Println(`处理中国请求：`, questionStrings(r.Question))
	rsp, err := s.doExchange(s.udp, r, s.chinaUpstream)
	if err != nil {
		log.Println(err, questionStrings(r.Question))
		dns.HandleFailed(w, r)
		return
	}
	if rsp.Rcode != dns.RcodeSuccess {
		s.writeMessage(w, rsp)
		log.Println(questionStrings(r.Question), answerStrings(r.Answer))
		return
	}
	s.saveIPSet(rsp, true)
	s.saveCache(r.Question[0], rsp)
	s.writeMessage(w, rsp)
}

func (s *Server) handleBanned(w dns.ResponseWriter, r *dns.Msg) {
	log.Println(`处理外国请求：`, questionStrings(r.Question))
	rsp, err := s.doExchange(s.tcp, r, s.bannedUpstream)
	if err != nil {
		log.Println(err, r)
		dns.HandleFailed(w, r)
		return
	}
	if rsp.Rcode != dns.RcodeSuccess {
		s.writeMessage(w, rsp)
		return
	}
	s.saveIPSet(rsp, false)
	s.saveCache(r.Question[0], rsp)
	s.writeMessage(w, rsp)
}

func (s *Server) handleDetect(w dns.ResponseWriter, r *dns.Msg) {
	log.Println(`处理检测请求：`, questionStrings(r.Question))

	ch := make(chan string, 2)

	var chinaRsp *dns.Msg
	var chinaErr error
	go func() {
		chinaRsp, chinaErr = s.doExchange(s.udp, r.Copy(), s.chinaUpstream)
		ch <- `china`
	}()
	var bannedRsp *dns.Msg
	var bannedErr error
	go func() {
		bannedRsp, bannedErr = s.doExchange(s.tcp, r.Copy(), s.bannedUpstream)
		ch <- `banned`
	}()

	// 如果中国的优先返回，优先判断。
	chinaReturned := <-ch == `china`

	// 如果外国的先返回，则必须等待中国返回。
	if !chinaReturned {
		<-ch
	}

	// 中国的服务器响应了处于中国路由范围内的IP地址，被简单认为是中国IP。
	if chinaErr == nil && chinaRsp.Rcode == dns.RcodeSuccess && len(chinaRsp.Answer) > 0 {
		allInChina := true
		for _, ans := range chinaRsp.Answer {
			switch ans.Header().Rrtype {
			case dns.TypeA:
				a := ans.(*dns.A)
				ip, _ := netip.AddrFromSlice(a.A)
				white := s.chinaRoutes.Contains(ip)
				allInChina = allInChina && white
			}
		}
		if allInChina {
			s.saveIPSet(chinaRsp, true)
			s.saveCache(r.Question[0], chinaRsp)
			s.writeMessage(w, chinaRsp)
			log.Printf("检测为中国地址：%s\n%s", questionStrings(r.Question), answerStrings(chinaRsp.Answer))
			return
		}
	}

	// 中国如果先返回，是没有等待外国的，需要再次等待。
	// ch是有缓冲的，即便上面的返回了，也是可以写的，即便没读，也不会导致goroutine泄露。
	if chinaReturned {
		<-ch
	}

	if bannedErr == nil && bannedRsp.Rcode == dns.RcodeSuccess && len(bannedRsp.Answer) > 0 {
		s.saveIPSet(bannedRsp, false)
		s.saveCache(r.Question[0], bannedRsp)
		s.writeMessage(w, bannedRsp)
		log.Printf("检测为外国地址：%s\n%s", questionStrings(r.Question), answerStrings(bannedRsp.Answer))
		return
	}

	// 随便返回一个即可。
	if rsp := utils.IIF(chinaRsp != nil, chinaRsp, bannedRsp); rsp != nil {
		s.writeMessage(w, rsp)
		log.Printf("检测失败：%s\n%s", questionStrings(r.Question), answerStrings(rsp.Answer))
	} else {
		dns.HandleFailed(w, r)
	}
}

// 注意：没有设置过期时间。
// TODO 不要把已经在路由列表里面的ip/net重复添加进去。
func (s *Server) saveIPSet(rsp *dns.Msg, white bool) {
	for _, ans := range rsp.Answer {
		switch ans.Header().Rrtype {
		case dns.TypeA:
			a := ans.(*dns.A)
			ip, _ := netip.AddrFromSlice(a.A)
			// 如果是白名单，且已存在，就不添加
			if white && s.chinaRoutes.Contains(ip) {
				// log.Println(`已存在于白名单中，不重复添加`)
				continue
			}
			set := utils.IIF(white, s.whiteSet4, s.blackSet4)
			AddIPSet(set, ip)
		case dns.TypeAAAA:
			a := ans.(*dns.AAAA)
			ip, _ := netip.AddrFromSlice(a.AAAA)
			// 如果是白名单，且已存在，就不添加
			if white && s.chinaRoutes.Contains(ip) {
				// log.Println(`已存在于白名单中，不重复添加`)
				continue
			}
			set := utils.IIF(white, s.whiteSet6, s.blackSet6)
			AddIPSet(set, ip)
		}
	}
}

func (s *Server) saveCache(q dns.Question, rsp *dns.Msg) {
	minTTL := uint32(300)
	for _, rr := range rsp.Answer {
		ttl := rr.Header().Ttl
		if ttl < minTTL {
			minTTL = ttl
		}
	}
	if minTTL <= 0 {
		log.Printf(`没有缓存：%v`, questionStrings([]dns.Question{q}))
		return
	}
	if minTTL < 300 {
		minTTL = 300
	}

	key := cacheKey{
		name:  q.Name,
		typ:   dns.Type(q.Qtype),
		class: dns.Class(q.Qclass),
	}
	s.cache.Set(key, cacheValue{
		// 好像可以不用复制。
		rsp.Copy(),
	}, time.Duration(time.Duration(minTTL)*time.Second))
	log.Printf("写入缓存：%v %s\n%s", key.name, key.typ.String(), answerStrings(rsp.Answer))
}

func answerStrings(ans []dns.RR) string {
	var s []string
	for _, a := range ans {
		s = append(s, a.String())
	}
	return strings.Join(s, "\n")
}

func questionStrings(qs []dns.Question) string {
	var s []string
	for _, q := range qs {
		s = append(s, fmt.Sprintf(`%s %s %s`, q.Name, dns.Class(q.Qclass).String(), dns.Type(q.Qtype).String()))
	}
	return strings.Join(s, "\n")
}

// 把域名拆成后缀用于依次匹配。
// abc.example.com. -> [abc.example.com, example.com, com]
func split(domain string) iter.Seq[string] {
	if domain[len(domain)-1] == '.' {
		domain = domain[0 : len(domain)-1]
	}
	return func(yield func(string) bool) {
		if !yield(domain) {
			return
		}
		for {
			dot := strings.IndexByte(domain, '.')
			if dot < 0 {
				return
			}
			remain := domain[dot+1:]
			if len(remain) <= 0 {
				return
			}
			if !yield(remain) {
				return
			}
			domain = remain
		}
	}
}

func (s *Server) handleFallback(w dns.ResponseWriter, r *dns.Msg) {
	rsp, err := s.doExchange(s.udp, r, s.chinaUpstream)
	if err != nil {
		log.Printf("dns forward error: %v\n%s", err, questionStrings(r.Question))
		dns.HandleFailed(w, r)
		return
	}
	s.writeMessage(w, rsp)

	// 打印一些尚未处理的日志，方便调试并去除这些警告。
	noLog := false
	switch {
	case r.Question[0].Qclass == dns.ClassINET && r.Question[0].Qtype == dns.TypeHTTPS:
		noLog = true
	}

	if !noLog {
		log.Printf("来自 %s 请求被回退了：%s\n%s", w.RemoteAddr().String(), questionStrings(r.Question), answerStrings(rsp.Answer))
	}
}

// 对写入有特殊需求的可以在写入之前处理一下。
func (s *Server) writeMessage(w dns.ResponseWriter, m *dns.Msg) {
	if s.dropIPv6Records {
		filterIPv6Records(m)
	}
	w.WriteMsg(m)
}

func filterIPv6Records(m *dns.Msg) {
	filter := func(records []dns.RR) []dns.RR {
		return slices.DeleteFunc(records, func(rr dns.RR) bool {
			return rr.Header().Rrtype == dns.TypeAAAA
		})
	}
	m.Answer = filter(m.Answer)
	m.Ns = filter(m.Ns)
	m.Extra = filter(m.Extra)
}

// 有时会遇到服务器超时响应（非我方错误）的情况下是应该重试的。
func (s *Server) doExchange(client *dns.Client, m *dns.Msg, server string) (rsp *dns.Msg, err error) {
	exchange := func() {
		rsp, _, err = client.Exchange(m, server)
	}

	for range 3 {
		exchange()
		if err == nil {
			break
		}
		if strings.Contains(err.Error(), `i/o timeout`) {
			time.Sleep(time.Second)
			continue
		}
		if strings.Contains(err.Error(), `connect: network is unreachable`) {
			break
		}
		log.Println(`其它未处理的DNS请求错误：`, err)
	}

	return
}
